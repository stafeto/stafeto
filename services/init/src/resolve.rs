// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The places a table names by PCI function (`At::Bar`, `At::Config`,
//! `Binding::msi_of`), found when init starts: init walks the buses the
//! platform's MCFG names (`pci::scan`), reads each BAR as the firmware set
//! it, measures its size once (`pci::measure`: never on a serial function,
//! which may be the console) and writes the result into a copy of the
//! table, which every later step of init reads (`table::table`). A record
//! whose function is not found stops the start with one line of the cause,
//! unless the platform lists it as optional: that record is left out and the
//! line says so.

use crate::PAGE;
use crate::table::{At, Binding, MAX_RECORDS, MSI_EVENT, Record, Window};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicUsize, Ordering};
use pci::{Config, Ecam, Kind, Refused};

/// The windows and bindings of a resolved table at most.
pub const MAX_WINDOWS: usize = 24;
pub const MAX_BINDINGS: usize = 24;
/// The records an optional rule may leave out of a table at most.
pub const MAX_SKIPPED: usize = 4;
/// The names of services the records that remain keep in their lists of
/// connections after the records that were left out are taken off them.
pub const MAX_NAMES: usize = 64;

/// What the platform gives the walk: the ECAM of the MCFG, the last bus
/// init walks (the buses of the firmware's numbering that hold functions;
/// a bridge to a further bus would be a function of class 0x0604 in the
/// walk, which the platform's test checks is not there), the shift from a
/// BAR's address to the CPU's for an I/O BAR (the host bridge's window), and
/// the records that may be left out.
#[derive(Clone, Copy, Debug)]
pub struct Platform {
    pub ecam: Ecam,
    pub scan_last_bus: u8,
    pub io_shift: u64,
    pub optional: &'static [&'static str],
}

impl Platform {
    /// The bytes of ECAM init maps for the walk.
    pub const fn window_len(&self) -> u64 {
        ((self.scan_last_bus - self.ecam.first_bus) as u64 + 1) << 20
    }
}

/// Why a record's function was not found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    NoFunction {
        id: u32,
        index: u8,
    },
    NoBar {
        id: u32,
        bar: u8,
    },
    /// The BAR is smaller than the window wants.
    Short {
        bar: u8,
        size: u64,
        wants: u64,
    },
    Measure {
        bar: u8,
        why: Refused,
    },
}

/// A record that cannot have its places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub record: &'static str,
    pub window: &'static str,
    pub cause: Cause,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Refusal {
            record,
            window,
            cause,
        } = self;
        match cause {
            Cause::NoFunction { id, index } => {
                write!(
                    f,
                    "{record} needs function {id:08x} #{index} for {window}: the walk found none"
                )
            }
            Cause::NoBar { id, bar } => {
                write!(
                    f,
                    "{record}: function {id:08x} has no BAR {bar} placed by the firmware for {window}"
                )
            }
            Cause::Short { bar, size, wants } => {
                write!(
                    f,
                    "{record}: BAR {bar} for {window} is {size:#x} bytes, the window wants {wants:#x}"
                )
            }
            Cause::Measure { bar, why } => {
                write!(f, "{record}: BAR {bar} for {window} not measured: {why:?}")
            }
        }
    }
}

/// The room a resolved table is built in.
pub struct Store {
    pub records: [Record; MAX_RECORDS],
    pub windows: [Window; MAX_WINDOWS],
    pub bindings: [Binding; MAX_BINDINGS],
    pub names: [&'static str; MAX_NAMES],
}

impl Store {
    pub const EMPTY: Store = Store {
        records: [Record::EMPTY; MAX_RECORDS],
        windows: [Window::fixed("", 0, 0, false); MAX_WINDOWS],
        bindings: [Binding::msi("", 0, 0); MAX_BINDINGS],
        names: [""; MAX_NAMES],
    };
}

/// Whether `table` names any place by function.
pub fn needs(table: &[Record]) -> bool {
    table.iter().any(|r| {
        r.windows
            .iter()
            .any(|w| !matches!(w.at, At::Fixed | At::Kept | At::Framebuffer))
            || r.bindings.iter().any(|b| b.of.is_some())
    })
}

/// The BARs measured at the start, each once: (function, BAR, bytes). Only the
/// BARs a window of the table names are measured, and those of the functions the
/// moving record may take (`candidates`); the console's are never written to.
#[derive(Clone, Copy, Debug, Default)]
pub struct Measured {
    pub list: [Option<(pci::Address, u8, u64)>; 16],
}

impl Measured {
    pub fn get(&self, at: pci::Address, bar: u8) -> Option<u64> {
        self.list
            .iter()
            .flatten()
            .find(|(a, b, _)| *a == at && *b == bar)
            .map(|(_, _, size)| *size)
    }

    fn put(&mut self, at: pci::Address, bar: u8, size: u64) {
        if let Some(slot) = self.list.iter_mut().find(|s| s.is_none()) {
            *slot = Some((at, bar, size));
        }
    }
}

/// A resolved table, the records the platform left out with their cause, and
/// the BARs measured on the way.
pub struct Resolved {
    pub table: &'static [Record],
    pub skipped: [Option<Refusal>; MAX_SKIPPED],
    pub measured: Measured,
    /// The walk index the moving record was placed at, when the table's own could not be.
    pub moved: Option<u8>,
}

/// `table` with each place found, built in `store`, which lives on.
/// `platform` says where to walk; `config` reads and writes the words of the
/// functions (a window over ECAM in init).
pub fn resolve(
    table: &[Record],
    platform: &Platform,
    config: &mut impl Config,
    store: &'static mut Store,
) -> Result<Resolved, Refusal> {
    let Store {
        records,
        windows,
        bindings,
        names,
    } = store;
    let (mut r_at, mut w_at, mut b_at) = (0, 0, 0);
    let mut ranges = [(0, 0, 0, 0); MAX_RECORDS];
    let mut skipped = [None; MAX_SKIPPED];
    let mut left_out = 0;
    let mut measured = Measured::default();
    let mut moved = None;
    for r in table {
        let (w_from, b_from) = (w_at, b_at);
        let mut outcome = place(
            r,
            platform,
            config,
            windows,
            &mut w_at,
            bindings,
            &mut b_at,
            &mut measured,
            None,
        );
        // The function at the moving record's hint is there and cannot be placed: the record is
        // not lost with it, the next function of its order is placed.
        let hint_unfit = matches!(&outcome, Err(f) if !matches!(f.cause, Cause::NoFunction { .. }));
        if r.name == MOVING
            && hint_unfit
            && let Some((list, tried)) = tries(table, r, platform, config)
        {
            for &index in &list[1..tried] {
                (w_at, b_at) = (w_from, b_from);
                let next = place(
                    r,
                    platform,
                    config,
                    windows,
                    &mut w_at,
                    bindings,
                    &mut b_at,
                    &mut measured,
                    Some(index),
                );
                if next.is_ok() {
                    (outcome, moved) = (next, Some(index));
                    break;
                }
            }
        }
        match outcome {
            Ok(()) => {
                records[r_at] = *r;
                ranges[r_at] = (w_from, w_at, b_from, b_at);
                r_at += 1;
            }
            Err(refusal) if platform.optional.contains(&r.name) && left_out < MAX_SKIPPED => {
                skipped[left_out] = Some(refusal);
                left_out += 1;
                (w_at, b_at) = (w_from, b_from);
            }
            Err(refusal) => return Err(refusal),
        }
    }
    // A record that connects to a service that was left out would make the table whole
    // no more: its list of connections goes on without that name.
    let mut name_ranges: [Option<(usize, usize)>; MAX_RECORDS] = [None; MAX_RECORDS];
    if left_out > 0 {
        let gone = |name: &str| skipped.iter().flatten().any(|s| s.record == name);
        let mut at = 0;
        for (record, range) in records.iter().zip(name_ranges.iter_mut()).take(r_at) {
            if record.connects.iter().any(|c| gone(c)) {
                let from = at;
                for c in record.connects.iter().filter(|c| !gone(c)) {
                    if let Some(slot) = names.get_mut(at) {
                        *slot = c;
                        at += 1;
                    }
                }
                *range = Some((from, at));
            }
        }
    }
    // The buffers are done with: from here they are shared and live on.
    let names: &'static [&'static str] = names;
    let windows: &'static [Window] = windows;
    let bindings: &'static [Binding] = bindings;
    for (record, ((w_from, w_to, b_from, b_to), n_range)) in
        records.iter_mut().zip(ranges.into_iter().zip(name_ranges))
    {
        record.windows = &windows[w_from..w_to];
        record.bindings = &bindings[b_from..b_to];
        if let Some((from, to)) = n_range {
            record.connects = &names[from..to];
        }
    }
    let records: &'static [Record] = records;
    Ok(Resolved {
        table: &records[..r_at],
        skipped,
        measured,
        moved,
    })
}

/// The walk indices `record`, the moving one of `table`, may take, in their order, and their
/// count (`order`). None for a record with no place by function.
fn tries(
    table: &[Record],
    record: &Record,
    platform: &Platform,
    config: &mut impl Config,
) -> Option<([u8; MAX_CANDIDATES], usize)> {
    let (id, hint) = record.windows.iter().find_map(function_of)?;
    let count = (0..u8::MAX)
        .take_while(|&i| locate(config, platform, id, i).is_some())
        .count() as u8;
    let held = |index| {
        table.iter().filter(|r| r.name != record.name).any(|r| {
            r.windows
                .iter()
                .filter_map(function_of)
                .any(|f| f == (id, index))
                || r.bindings.iter().any(|b| b.of == Some((id, index)))
        })
    };
    Some(order(hint, count, held))
}

/// The `index`-th function with PCI id `id` in the walk the platform names.
fn locate(
    config: &mut impl Config,
    platform: &Platform,
    id: u32,
    index: u8,
) -> Option<pci::Function> {
    pci::find(
        config,
        platform.ecam.first_bus,
        platform.scan_last_bus,
        id,
        index as usize,
    )
}

/// Turns memory decoding, bus mastering on and INTx off in the function the table
/// gives a window over: the firmware leaves them off. The inverse write is the
/// stop of the record (`Write` on the command word).
fn enable(config: &mut impl Config, at: pci::Address) {
    if !cfg!(feature = "break-no-enable") {
        pci::enable(config, at);
    }
}

/// The functions `place` turned on for a record, so that a record left out (whatever step
/// of it failed after the first window) leaves none of them able to master the bus.
struct Enabled {
    at: [Option<pci::Address>; MAX_WINDOWS],
    count: usize,
    /// A place a record may take later: its function stays as the firmware left it.
    quiet: bool,
    /// The walk index of every function the record names, over the table's own.
    at_index: Option<u8>,
}

impl Enabled {
    fn note(&mut self, at: pci::Address) {
        if self.at.iter().flatten().all(|a| *a != at) && self.count < MAX_WINDOWS {
            self.at[self.count] = Some(at);
            self.count += 1;
        }
    }
}

// The buffers and their fill counts are the caller's; a struct for them would only rename them.
#[allow(clippy::too_many_arguments)]
fn place(
    r: &Record,
    platform: &Platform,
    config: &mut impl Config,
    windows: &mut [Window; MAX_WINDOWS],
    w_at: &mut usize,
    bindings: &mut [Binding; MAX_BINDINGS],
    b_at: &mut usize,
    measured: &mut Measured,
    at_index: Option<u8>,
) -> Result<(), Refusal> {
    let mut enabled = Enabled {
        at: [None; MAX_WINDOWS],
        count: 0,
        quiet: false,
        at_index,
    };
    let placed = place_in(
        r,
        platform,
        config,
        windows,
        w_at,
        bindings,
        b_at,
        measured,
        &mut enabled,
    );
    // An error after the first enable (a short BAR, a binding without its function, any
    // later step): the record is left out and its devices stop mastering the bus.
    if placed.is_err() && !cfg!(feature = "break-master-left") {
        for at in enabled.at.iter().flatten() {
            pci::disable_master(config, *at);
        }
    }
    placed
}

#[allow(clippy::too_many_arguments)]
fn place_in(
    r: &Record,
    platform: &Platform,
    config: &mut impl Config,
    windows: &mut [Window; MAX_WINDOWS],
    w_at: &mut usize,
    bindings: &mut [Binding; MAX_BINDINGS],
    b_at: &mut usize,
    measured: &mut Measured,
    enabled: &mut Enabled,
) -> Result<(), Refusal> {
    let refuse = |window, cause| Refusal {
        record: r.name,
        window,
        cause,
    };
    let w_from = *w_at;
    for w in r.windows {
        let found = match w.at {
            At::Fixed | At::Kept | At::MsixFound | At::Framebuffer => *w,
            At::MsixTable { id, index } | At::MsixPba { id, index } => {
                let f = locate(config, platform, id, enabled.at_index.unwrap_or(index))
                    .ok_or(refuse(w.name, Cause::NoFunction { id, index }))?;
                let pba = matches!(w.at, At::MsixPba { .. });
                let made = &windows[w_from..*w_at];
                // The BARs a write-combined window of the record is over.
                let combined = |bar: u8| {
                    r.windows
                        .iter()
                        .any(|w| w.write_combine && w.at == At::Bar { id, index, bar })
                };
                match msix_pages(config, &f, pba, made, &combined, measured) {
                    Some((base, len)) => Window {
                        base,
                        len,
                        at: At::MsixFound,
                        ..*w
                    },
                    None => continue,
                }
            }
            At::Config { id, index } => {
                let f = locate(config, platform, id, enabled.at_index.unwrap_or(index))
                    .ok_or(refuse(w.name, Cause::NoFunction { id, index }))?;
                if !enabled.quiet {
                    enable(config, f.at);
                    enabled.note(f.at);
                }
                Window {
                    base: platform.ecam.address(f.at).unwrap_or(0),
                    len: PAGE,
                    at: At::Fixed,
                    ..*w
                }
            }
            At::Bar { id, index, bar } | At::BarWhole { id, index, bar } => {
                let whole = w.write_combine
                    || (matches!(w.at, At::BarWhole { .. }) && !cfg!(feature = "break-bar-whole"));
                let f = locate(config, platform, id, enabled.at_index.unwrap_or(index))
                    .ok_or(refuse(w.name, Cause::NoFunction { id, index }))?;
                let found_bar = pci::bar(config, f.at, bar as usize).filter(|b| b.base != 0);
                // A write-combined window exists where the function has its BAR and the
                // BAR is prefetchable (reads of it may run ahead of the program with no
                // effect); elsewhere the record has no such window and the service runs
                // without it (kernel decision llq, 2026-12-18).
                if w.write_combine {
                    match found_bar {
                        Some(b) if b.prefetchable || cfg!(feature = "break-table-wc-any-bar") => {}
                        _ => continue,
                    }
                }
                let b = found_bar.ok_or(refuse(w.name, Cause::NoBar { id, bar }))?;
                // Each BAR is measured once.
                let size = match measured.get(f.at, bar) {
                    Some(size) if !cfg!(feature = "break-measure-twice") => size,
                    _ => {
                        let size = pci::measure(config, &f, &b)
                            .map_err(|why| refuse(w.name, Cause::Measure { bar, why }))?;
                        measured.put(f.at, bar, size);
                        size
                    }
                };
                if !enabled.quiet {
                    enable(config, f.at);
                    enabled.note(f.at);
                }
                // The window over the whole BAR the walk measured, whatever it is, when the
                // record wants a part of it at least.
                if w.write_combine && size < w.base + w.len {
                    continue;
                }
                if size < w.base + w.len && !cfg!(feature = "break-bar-size") {
                    return Err(refuse(
                        w.name,
                        Cause::Short {
                            bar,
                            size,
                            wants: w.base + w.len,
                        },
                    ));
                }
                let shift = if b.kind == Kind::Io {
                    platform.io_shift
                } else {
                    0
                };
                Window {
                    base: b.base
                        + shift
                        + if cfg!(feature = "break-bar-offset") {
                            0
                        } else {
                            w.base
                        },
                    len: if whole { size - w.base } else { w.len },
                    at: At::Fixed,
                    ..*w
                }
            }
        };
        windows[*w_at] = found;
        *w_at += 1;
    }
    for b in r.bindings {
        let mut found = *b;
        if let Some((id, index)) = b.of {
            let f = locate(config, platform, id, enabled.at_index.unwrap_or(index))
                .ok_or(refuse(b.name, Cause::NoFunction { id, index }))?;
            found.line = MSI_EVENT | f.at.rid() << 8 | (b.line & 0xFF);
            found.of = None;
        }
        bindings[*b_at] = found;
        *b_at += 1;
    }
    Ok(())
}

/// The whole pages of the MSI-X table of `f` (of its pending bit array when `pba`), as a
/// physical base and a length, for a window of their own. None where the record needs no such
/// window or may have none: no capability; a BIR that names no BAR (the upper half of a 64-bit
/// BAR, a BAR of ports, an empty or unmeasurable one, one under a page); a range that ends past
/// the BAR; the BAR of a write-combined window, whose pages would then have two memory types;
/// or pages that a window of `made`, the windows of the record so far, holds already.
fn msix_pages(
    config: &mut impl Config,
    f: &pci::Function,
    pba: bool,
    made: &[Window],
    combined: &dyn Fn(u8) -> bool,
    measured: &mut Measured,
) -> Option<(u64, u64)> {
    let at = f.at;
    let m = pci::msix(|offset| config.read(at, offset))?;
    let (bir, offset, bytes) = if pba {
        let bytes = 8 * u64::from(m.vectors.div_ceil(64));
        (m.pba_bar, u64::from(m.pba_offset), bytes)
    } else {
        (m.bar, u64::from(m.offset), 16 * u64::from(m.vectors))
    };
    let bir = if cfg!(feature = "break-msix-bar-zero") {
        0
    } else {
        bir
    };
    let mut next = 0;
    while next < usize::from(bir) {
        next += pci::bar(config, at, next)?.registers();
    }
    if next != usize::from(bir) || combined(bir) {
        return None;
    }
    let b = pci::bar(config, at, next).filter(|b| b.base != 0 && b.kind != Kind::Io)?;
    let size = match measured.get(at, bir) {
        Some(size) => size,
        None => {
            let size = pci::measure(config, f, &b).ok()?;
            measured.put(at, bir, size);
            size
        }
    };
    let start = offset & !(PAGE - 1);
    let end = (offset + bytes).next_multiple_of(PAGE);
    if size < PAGE || end > size && !cfg!(feature = "break-msix-size") {
        return None;
    }
    let (base, len) = (b.base + start, end - start);
    if made
        .iter()
        .any(|w| w.base <= base && base + len <= w.base + w.len)
    {
        return None;
    }
    Some((base, len))
}

/// The record that may move to another function: the disk service of the data volume, whose
/// function is the one whose controller answers to the name the record wants.
pub const MOVING: &str = "datadisk";
/// The functions the moving record tries at most, the one the table names among them.
pub const MAX_CANDIDATES: usize = 4;
/// The windows and the bindings of one place of the moving record.
pub const MOVING_WINDOWS: usize = 4;

/// The exit code of a disk service whose controller has another name, while init has a function
/// left for it (`nvme_blk::NOT_THIS_VOLUME`): the one end of an instance that moves the record on.
pub const NOT_THIS_VOLUME: u64 = 9;

/// The bit of the kind byte of its arguments by which the disk service is told that init has a
/// further function for it (`nvme_blk::MORE`).
pub const MORE: u8 = 0x80;

/// The walk indices the moving record tries, in their order: `hint`, the table's own, then the
/// others of the `found` functions with its id in the order of the walk. An index another record
/// names (`held`) is never one. The count of them beside.
pub fn order(hint: u8, found: u8, held: impl Fn(u8) -> bool) -> ([u8; MAX_CANDIDATES], usize) {
    let mut list = [hint; MAX_CANDIDATES];
    let mut count = 1;
    for index in (0..found).filter(|&i| i != hint && !held(i)) {
        if count < MAX_CANDIDATES {
            list[count] = index;
            count += 1;
        }
    }
    (list, count)
}

/// The room of one place the moving record may take: a table that differs in that record alone.
pub struct Spare {
    records: [Record; MAX_RECORDS],
    windows: [Window; MOVING_WINDOWS],
    bindings: [Binding; MOVING_WINDOWS],
}

impl Spare {
    pub const EMPTY: Spare = Spare {
        records: [Record::EMPTY; MAX_RECORDS],
        windows: [Window::fixed("", 0, 0, false); MOVING_WINDOWS],
        bindings: [Binding::msi("", 0, 0); MOVING_WINDOWS],
    };
}

/// The tables of the places the moving record may take, the first the resolved one.
#[derive(Clone, Copy)]
pub struct Places {
    pub tables: [&'static [Record]; MAX_CANDIDATES],
    /// The walk index of the function of each.
    pub index: [u8; MAX_CANDIDATES],
    pub count: usize,
}

/// The places of the record MOVING of `named`, whose resolved table is `found`: one for each
/// function of `order`, built in `spare`, with no function turned on. None where the table has no
/// such record with a place by function, or the walk has one function for it alone.
pub fn places(
    named: &[Record],
    found: &'static [Record],
    platform: &Platform,
    config: &mut impl Config,
    spare: &'static mut [Spare; MAX_CANDIDATES - 1],
    measured: &mut Measured,
    first: Option<u8>,
) -> Option<Places> {
    let at = found.iter().position(|r| r.name == MOVING)?;
    let record = named.iter().find(|r| r.name == MOVING)?;
    let (list, tried) = tries(named, record, platform, config)?;
    // The one `found` holds: the hint, or the next that could be placed (`Resolved::moved`).
    let first = first.unwrap_or(list[0]);
    let mut made = Places {
        tables: [found; MAX_CANDIDATES],
        index: [first; MAX_CANDIDATES],
        count: 1,
    };
    let further = list[..tried].iter().filter(|&&index| index != first);
    for (spare, &index) in spare.iter_mut().zip(further) {
        let Spare {
            records,
            windows,
            bindings,
        } = spare;
        let mut whole_windows = [Window::fixed("", 0, 0, false); MAX_WINDOWS];
        let mut whole_bindings = [Binding::msi("", 0, 0); MAX_BINDINGS];
        let (mut w_at, mut b_at) = (0, 0);
        let mut enabled = Enabled {
            at: [None; MAX_WINDOWS],
            count: 0,
            quiet: true,
            at_index: Some(index),
        };
        let placed = place_in(
            record,
            platform,
            config,
            &mut whole_windows,
            &mut w_at,
            &mut whole_bindings,
            &mut b_at,
            measured,
            &mut enabled,
        );
        if placed.is_err() || w_at > MOVING_WINDOWS || b_at > MOVING_WINDOWS {
            continue;
        }
        windows[..w_at].copy_from_slice(&whole_windows[..w_at]);
        bindings[..b_at].copy_from_slice(&whole_bindings[..b_at]);
        records[..found.len()].copy_from_slice(found);
        let windows: &'static [Window] = windows;
        let bindings: &'static [Binding] = bindings;
        records[at].windows = &windows[..w_at];
        records[at].bindings = &bindings[..b_at];
        let records: &'static [Record] = records;
        made.tables[made.count] = &records[..found.len()];
        made.index[made.count] = index;
        made.count += 1;
    }
    (made.count > 1).then_some(made)
}

/// The function a window names by its PCI id and walk index.
fn function_of(w: &Window) -> Option<(u32, u8)> {
    match w.at {
        At::Bar { id, index, .. }
        | At::BarWhole { id, index, .. }
        | At::Config { id, index }
        | At::MsixTable { id, index }
        | At::MsixPba { id, index } => Some((id, index)),
        At::Fixed | At::Kept | At::MsixFound | At::Framebuffer => None,
    }
}

static PLACES: [AtomicPtr<Record>; MAX_CANDIDATES] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CANDIDATES];
static PLACE_INDEX: [AtomicU8; MAX_CANDIDATES] = [const { AtomicU8::new(0) }; MAX_CANDIDATES];
static PLACE_COUNT: AtomicUsize = AtomicUsize::new(0);
static PLACE: AtomicUsize = AtomicUsize::new(0);
static SETTLED: AtomicBool = AtomicBool::new(false);

/// Keeps the places of the moving record. Init does it once, after `install`, before the
/// worker starts.
pub fn keep(places: &Places) {
    for i in 0..places.count {
        PLACES[i].store(places.tables[i].as_ptr().cast_mut(), Ordering::Release);
        PLACE_INDEX[i].store(places.index[i], Ordering::Release);
    }
    PLACE_COUNT.store(places.count, Ordering::Release);
}

/// The search of the moving record for its function ends here, counted from its first start:
/// twice what the disk service gives one bring-up of its controller (60 s), so that an honest
/// slow disk that takes a whole bring-up is still found. A controller that fails slowly never
/// reaches BREAK_AFTER failures within WINDOW_NS, and without this bound the clients init holds
/// back would wait for good. The record that passes it is broken at its next failure
/// (`search_ends`).
pub const SEARCH_NS: u64 = 120_000_000_000;

/// The first start of that search, as a reading of the counter (`rt::time::now`, ticks). The
/// reading stays inside, so that no time in nanoseconds is ever taken from it.
#[derive(Clone, Copy)]
pub struct SearchStart(u64);

impl SearchStart {
    /// The search that began when the counter read `ticks`.
    pub const fn at(ticks: u64) -> SearchStart {
        SearchStart(ticks)
    }
}

/// Whether the failure with exit code `code` ends the search: SEARCH_NS have passed since
/// `start` when the counter reads `now`, both in ticks that `ticks_to_ns` scales. A move to the
/// next function (NOT_THIS_VOLUME while one is left) never ends it: the search has
/// MAX_CANDIDATES functions at most and ends by itself.
pub fn search_ends(
    start: Option<SearchStart>,
    code: Option<u64>,
    has_next: bool,
    now: u64,
    ticks_to_ns: impl FnOnce(u64) -> u64,
) -> bool {
    let moves = code == Some(NOT_THIS_VOLUME) && has_next;
    !moves && start.is_some_and(|s| ticks_to_ns(now.saturating_sub(s.0)) >= SEARCH_NS)
}

/// Whether the record at `place` of the table still looks for its function: it has more places
/// than one and no instance of it said READY.
pub fn looking(place: usize) -> bool {
    PLACE_COUNT.load(Ordering::Acquire) > 1
        && !SETTLED.load(Ordering::Acquire)
        && table().get(place).is_some_and(|r| r.name == MOVING)
}

/// Whether the record at `place` has a function left to try after this one.
pub fn has_next(place: usize) -> bool {
    looking(place) && PLACE.load(Ordering::Acquire) + 1 < PLACE_COUNT.load(Ordering::Acquire)
}

/// The walk index of the function the moving record is at.
pub fn current_index() -> u8 {
    PLACE_INDEX[PLACE.load(Ordering::Acquire)].load(Ordering::Acquire)
}

/// The moving record takes its next function: the table that names it is installed. Init does it
/// on its main thread, once the device of the function before is stopped and no instance of the
/// record is left.
pub fn advance() {
    let next = PLACE.load(Ordering::Acquire) + 1;
    PLACE.store(next, Ordering::Release);
    INSTALLED.store(PLACES[next].load(Ordering::Acquire), Ordering::Release);
}

/// The moving record stays where it is until the machine starts again.
pub fn settle() {
    SETTLED.store(true, Ordering::Release);
}

static INSTALLED: AtomicPtr<Record> = AtomicPtr::new(core::ptr::null_mut());
static INSTALLED_LEN: AtomicUsize = AtomicUsize::new(0);

/// Makes `table`, resolved, the table of init (`table`). Init does it once,
/// on its main thread, before the worker starts.
pub fn install(table: &'static [Record]) {
    INSTALLED_LEN.store(table.len(), Ordering::Release);
    INSTALLED.store(table.as_ptr().cast_mut(), Ordering::Release);
}

/// The table init runs: the resolved one once installed, `TABLE` otherwise.
pub fn table() -> &'static [Record] {
    let at = INSTALLED.load(Ordering::Acquire);
    if at.is_null() {
        return crate::table::TABLE;
    }
    // SAFETY: `install` stores a `'static` slice, its length first; the
    // pointer is read first with Acquire, so the length is the slice's.
    unsafe { core::slice::from_raw_parts(at, INSTALLED_LEN.load(Ordering::Acquire)) }
}

/// What the walk shows of one function: who it is, its BARs as the firmware
/// set them with their sizes (measured here, once, so `None` for the console
/// function and for a BAR that failed), and its MSI-X capability.
pub struct Line {
    pub function: pci::Function,
    pub bars: [Option<(pci::Bar, Option<u64>)>; pci::BARS],
    pub msix: Option<pci::Msix>,
}

impl fmt::Display for Line {
    /// `pci 00:05.0 1d0f:ec20 rev 00 class 020000 bar0 0x80004000+0x4000
    /// msix 9 bir 4 table 0x0 pba 0x1000`; a BAR of unknown size shows `+?`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Function { at, .. } = self.function;
        write!(
            f,
            "pci {:02x}:{:02x}.{} {:04x}:{:04x} rev {:02x} class {:06x}",
            at.bus,
            at.device,
            at.function,
            self.function.vendor,
            self.function.device,
            self.function.revision,
            self.function.class
        )?;
        for (n, bar) in self.bars.iter().enumerate() {
            if let Some((bar, size)) = bar {
                let kind = if bar.kind == Kind::Io { "io " } else { "" };
                write!(f, " bar{n} {kind}{:#x}", bar.base)?;
                match size {
                    Some(size) => write!(f, "+{size:#x}")?,
                    None => write!(f, "+?")?,
                }
            }
        }
        if let Some(m) = self.msix {
            write!(
                f,
                " msix {} bir {} table {:#x} pba {:#x}",
                m.vectors, m.bar, m.offset, m.pba_offset
            )?;
        }
        Ok(())
    }
}

use pci::Function;

/// Walks the buses of `platform` once and gives `show` a `Line` for each
/// function: the lines init prints at its start, so that the console shows
/// every function of the instance with its BARs. Nothing is written: the size of a
/// BAR is shown when `measured` has it (the BARs the table's windows name, measured
/// once by `resolve` and `places`), and `+?` otherwise, so the console is left
/// alone.
pub fn list(
    config: &mut impl Config,
    platform: &Platform,
    measured: &Measured,
    mut show: impl FnMut(&Line),
) {
    let mut found = [None; 32 * 8];
    let mut count = 0;
    pci::scan(
        config,
        platform.ecam.first_bus,
        platform.scan_last_bus,
        |f| {
            if count < found.len() {
                found[count] = Some(f);
                count += 1;
            }
            true
        },
    );
    for function in found.iter().flatten() {
        let mut bars = [None; pci::BARS];
        let mut n = 0;
        while n < pci::BARS {
            let Some(bar) = pci::bar(config, function.at, n) else {
                break;
            };
            let registers = bar.registers();
            let empty = bar.base == 0;
            if !empty {
                bars[n] = Some((bar, measured.get(function.at, n as u8)));
            }
            n += registers;
        }
        let at = function.at;
        let msix = pci::msix(|offset| config.read(at, offset));
        show(&Line {
            function: *function,
            bars,
            msix,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{Kind, Restart, Shares};
    use pci::fake::{ENA, Fake, t4g};
    use pci::{Address, Ecam};

    const PLATFORM: Platform = Platform {
        ecam: Ecam {
            base: 0x2000_0000,
            first_bus: 0,
            last_bus: 255,
        },
        scan_last_bus: 0,
        io_shift: 0x3eff_0000,
        optional: &["optional"],
    };

    fn window(name: &'static str, base: u64, len: u64, at: At) -> Window {
        Window {
            name,
            base,
            len,
            duplicate: false,
            write_combine: false,
            at,
        }
    }

    /// A write-combined window of the first function with `id` over BAR `bar`.
    fn combined(name: &'static str, id: u32, bar: u8, len: u64) -> Window {
        Window {
            write_combine: true,
            ..window(name, 0, len, At::Bar { id, index: 0, bar })
        }
    }

    const ENA_ID: u32 = 0x1d0f_ec20;

    /// A write-combined window is made over a prefetchable BAR, whole as the walk measured
    /// it, and the other windows of the record keep their places; where the function has
    /// no such BAR, or the BAR is not prefetchable, the record has no such window.
    /// Fails under `break-table-wc-any-bar` (the second case).
    #[test]
    fn a_write_combined_window_is_made_over_a_prefetchable_bar_only() {
        let w: &'static [Window] = Box::leak(Box::new([
            window(
                "bar",
                0,
                0x4000,
                At::Bar {
                    id: ENA_ID,
                    index: 0,
                    bar: 0,
                },
            ),
            combined("llq", ENA_ID, 2, 0x1000),
        ]));
        let t = [record("net", w, &[])];
        let found = resolve_one(&t, &mut pci::fake::c6g()).unwrap();
        let made = found.table[0].windows;
        assert_eq!(made.len(), 2);
        assert_eq!(
            (
                made[1].name,
                made[1].base,
                made[1].len,
                made[1].write_combine
            ),
            ("llq", 0x8000_0000, 0x10_0000, true)
        );
        // The record of EC2, resolved on a c6g.medium, has the window fixed and passes the check
        // of the table (the check of the table of init after the places were found).
        let net = [crate::table::aws::NET];
        let found = resolve_one(&net, &mut pci::fake::c6g()).unwrap();
        let record = found.table[0];
        assert!(
            record
                .windows
                .iter()
                .any(|w| w.name == "llq" && w.write_combine)
        );
        assert_eq!(crate::table::check_record(&record), Ok(()));
        // No BAR 2 (a t4g.small).
        let found = resolve_one(&t, &mut t4g()).unwrap();
        assert_eq!(found.table[0].windows.len(), 1);
        assert_eq!(found.table[0].windows[0].name, "bar");
        // A BAR 2 that is not prefetchable.
        let mut config = t4g();
        config.mem32(ENA, 2, 0x8000_0000, 0x10_0000);
        let found = resolve_one(&t, &mut config).unwrap();
        assert_eq!(found.table[0].windows.len(), 1);
    }

    /// The windows of the record of EC2 by name, resolved over `config`: (base, len) of the
    /// ones over the MSI-X table and its pending bit array.
    fn msix_windows(config: &mut Fake) -> [Option<(u64, u64)>; 2] {
        let net = [crate::table::aws::NET];
        let found = resolve_one(&net, config).unwrap();
        let record = found.table[0];
        assert_eq!(crate::table::check_record(&record), Ok(()));
        ["msix", "msixpba"].map(|name| {
            record
                .windows
                .iter()
                .find(|w| w.name == name)
                .map(|w| (w.base, w.len))
        })
    }

    /// Init gives a window over the pages of the table and of the array in the BAR the
    /// capability names, and none where BAR 0, mapped whole, holds them. Fails under
    /// `break-msix-bar-zero`.
    #[test]
    fn the_windows_of_msix_follow_the_capability() {
        assert_eq!(msix_windows(&mut t4g()), [None, None]);
        assert_eq!(msix_windows(&mut pci::fake::c6g()), [None, None]);
        assert_eq!(
            msix_windows(&mut pci::fake::c6gn()),
            [Some((0x8008_8000, 0x1000)), Some((0x8008_9000, 0x1000))],
            "c6gn.xlarge"
        );
        // A window the walk placed stays one of the start data.
        let net = [crate::table::aws::NET];
        let found = resolve_one(&net, &mut pci::fake::c6gn()).unwrap();
        let start: Vec<&str> = found.table[0]
            .windows
            .iter()
            .filter(|w| crate::table::is_start_window(w))
            .map(|w| w.name)
            .collect();
        assert_eq!(start, ["msix", "msixpba", "llq"]);
        // The array in the page of the table takes no window of its own.
        let mut config = pci::fake::c6gn();
        config.msix(ENA, 8, (1, 0x1000), (1, 0x1800));
        assert_eq!(
            msix_windows(&mut config),
            [Some((0x8008_9000, 0x1000)), None]
        );
    }

    /// No window over a range that is not the function's own pages of one memory type: the
    /// record stays and the service polls. Fails under `break-msix-size`.
    #[test]
    fn a_window_of_msix_is_made_over_a_sound_range_only() {
        let table_at = |bir: u8, offset: u32, change: &dyn Fn(&mut Fake)| {
            let mut config = pci::fake::c6gn();
            config.msix(ENA, 8, (bir, offset), (1, 0x1f00));
            change(&mut config);
            msix_windows(&mut config)[0]
        };
        let none = |_: &mut Fake| {};
        assert!(
            table_at(1, 0x1f80, &none).is_some(),
            "the last entries of the BAR"
        );
        assert_eq!(
            table_at(1, 0x1f90, &none),
            None,
            "an entry past the end of the BAR"
        );
        assert_eq!(
            table_at(1, 0xFFFF_FFF8, &none),
            None,
            "an offset near 4 GiB"
        );
        assert_eq!(
            table_at(2, 0, &none),
            None,
            "the BAR of the write-combined window"
        );
        assert_eq!(table_at(6, 0, &none), None, "no such BAR");
        assert_eq!(table_at(3, 0, &none), None, "an empty BAR");
        assert_eq!(
            table_at(4, 0, &|c| c.mem64(ENA, 3, 0x9000_0000, 0x4000)),
            None,
            "the upper half of a 64-bit BAR"
        );
        assert_eq!(
            table_at(1, 0, &|c| c.io(ENA, 1, 0x1000, 0x1000)),
            None,
            "a BAR of ports"
        );
        assert_eq!(
            table_at(1, 0, &|c| c.mem32(ENA, 1, 0x8008_8800, 0x800)),
            None,
            "a BAR under a page"
        );
    }

    fn record(
        name: &'static str,
        windows: &'static [Window],
        bindings: &'static [Binding],
    ) -> Record {
        Record {
            name,
            kind: Kind::Client,
            restart: Restart::Never,
            shares: Shares::CREATOR,
            windows,
            bindings,
            ..Record::EMPTY
        }
    }

    fn resolve_one(table: &[Record], config: &mut Fake) -> Result<Resolved, Refusal> {
        let store: &'static mut Store = Box::leak(Box::new(Store::EMPTY));
        resolve(table, &PLATFORM, config, store)
    }

    const NVME: u32 = 0x1d0f_8061;

    #[test]
    fn a_window_in_a_bar_starts_at_the_bar_plus_its_offset() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "doorbells",
            0x1000,
            0x1000,
            At::Bar {
                id: NVME,
                index: 0,
                bar: 0,
            },
        )]));
        let t = [record("nvme", w, &[])];
        let found = resolve_one(&t, &mut t4g()).unwrap();
        let w = found.table[0].windows[0];
        // The first NVMe of the walk is at 80008000 (device 4).
        assert_eq!(
            (w.base, w.len, w.at),
            (0x8000_8000 + 0x1000, 0x1000, At::Fixed)
        );
    }

    #[test]
    fn the_index_picks_the_function_in_the_order_of_the_walk() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x4000,
            At::Bar {
                id: NVME,
                index: 1,
                bar: 0,
            },
        )]));
        let t = [record("nvme", w, &[])];
        let found = resolve_one(&t, &mut t4g()).unwrap();
        // The second NVMe is device 0x1f.
        assert_eq!(found.table[0].windows[0].base, 0x8000_0000);
    }

    #[test]
    fn a_window_longer_than_the_bar_is_refused() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0x2000,
            0x4000,
            At::Bar {
                id: NVME,
                index: 0,
                bar: 0,
            },
        )]));
        let t = [record("nvme", w, &[])];
        let e = resolve_one(&t, &mut t4g()).err().unwrap();
        assert_eq!(
            e.cause,
            Cause::Short {
                bar: 0,
                size: 0x4000,
                wants: 0x6000
            }
        );
        assert!(e.to_string().contains("BAR 0 for regs is 0x4000 bytes"));
    }

    /// Fails under `break-master-left`.
    #[test]
    fn a_record_that_fails_after_the_enable_leaves_bus_mastering_off() {
        let mut config = t4g();
        config.words.insert((ENA, pci::COMMAND), 0);
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0x2000,
            0x4000,
            At::Bar {
                id: 0x1d0f_ec20,
                index: 0,
                bar: 0,
            },
        )]));
        let e = resolve_one(&[record("net", w, &[])], &mut config)
            .err()
            .unwrap();
        assert!(matches!(e.cause, Cause::Short { .. }));
        assert_eq!(config.words[&(ENA, pci::COMMAND)] & pci::BUS_MASTER, 0);
    }

    /// Fails under `break-master-left`.
    #[test]
    fn a_record_whose_binding_fails_after_the_windows_leaves_bus_mastering_off() {
        let mut config = t4g();
        config.words.insert((ENA, pci::COMMAND), 0);
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x1000,
            At::Bar {
                id: 0x1d0f_ec20,
                index: 0,
                bar: 0,
            },
        )]));
        // The vector belongs to a function the instance does not have.
        let b: &'static [Binding] =
            Box::leak(Box::new([Binding::msi_of("irq0", 0x1d0f_ffff, 0, 0)]));
        let e = resolve_one(&[record("net", w, b)], &mut config)
            .err()
            .unwrap();
        assert!(matches!(e.cause, Cause::NoFunction { .. }));
        assert_eq!(
            config.words[&(ENA, pci::COMMAND)] & pci::BUS_MASTER,
            0,
            "the window turned the function on and the binding failed after it"
        );
    }

    #[test]
    fn a_bar_the_firmware_left_empty_or_missing_is_refused() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x1000,
            At::Bar {
                id: NVME,
                index: 0,
                bar: 3,
            },
        )]));
        let t = [record("nvme", w, &[])];
        let e = resolve_one(&t, &mut t4g()).err().unwrap();
        assert_eq!(e.cause, Cause::NoBar { id: NVME, bar: 3 });
    }

    #[test]
    fn the_console_function_is_not_measured_and_nothing_is_written_to_it() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x1000,
            At::Bar {
                id: 0x1d0f_8250,
                index: 0,
                bar: 0,
            },
        )]));
        let t = [record("console", w, &[])];
        let mut config = t4g();
        config.log.clear();
        let e = resolve_one(&t, &mut config).err().unwrap();
        assert_eq!(
            e.cause,
            Cause::Measure {
                bar: 0,
                why: Refused::Console
            }
        );
        assert!(config.log.is_empty());
    }

    #[test]
    fn a_record_that_connects_to_a_service_left_out_goes_on_without_that_name() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x1000,
            At::Bar {
                id: 0x1d0f_ffff,
                index: 0,
                bar: 0,
            },
        )]));
        let t = [
            record("optional", w, &[]),
            Record {
                connects: &["a", "optional", "b"],
                ..record("one", &[], &[])
            },
            Record {
                connects: &["optional"],
                ..record("only", &[], &[])
            },
            Record {
                connects: &["a"],
                ..record("clean", &[], &[])
            },
        ];
        let found = resolve_one(&t, &mut t4g()).unwrap();
        let connects: Vec<_> = found.table.iter().map(|r| (r.name, r.connects)).collect();
        assert_eq!(
            connects,
            [
                ("one", &["a", "b"][..]),
                ("only", &[][..]),
                ("clean", &["a"][..])
            ]
        );
    }

    #[test]
    fn a_missing_function_stops_the_start_unless_its_record_is_optional() {
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x1000,
            At::Config {
                id: 0x1234_5678,
                index: 0,
            },
        )]));
        let e = resolve_one(&[record("needed", w, &[])], &mut t4g())
            .err()
            .unwrap();
        assert_eq!(
            e.cause,
            Cause::NoFunction {
                id: 0x1234_5678,
                index: 0
            }
        );
        let t = [record("optional", w, &[]), record("kept", &[], &[])];
        let found = resolve_one(&t, &mut t4g()).unwrap();
        assert_eq!(found.table.len(), 1);
        assert_eq!(found.table[0].name, "kept");
        assert_eq!(found.skipped[0].unwrap().record, "optional");
        assert!(
            found.skipped[0]
                .unwrap()
                .to_string()
                .contains("walk found none")
        );
    }

    #[test]
    fn an_msi_binding_takes_the_rid_of_the_function() {
        let b: &'static [Binding] =
            Box::leak(Box::new([Binding::msi_of("vector0", 0x1d0f_ec20, 0, 3)]));
        let t = [record("ena", &[], b)];
        let found = resolve_one(&t, &mut t4g()).unwrap();
        let got = found.table[0].bindings[0];
        // Device 5, function 0: RID 0x28.
        assert_eq!(got.event(), Some((ENA.rid(), 3)));
        assert_eq!(ENA.rid(), 0x28);
        assert_eq!(got.of, None);
        assert_eq!(crate::table::msi_events(&found.table[0], 0x28), 1);
    }

    #[test]
    fn an_io_bar_gets_the_shift_of_the_bridge_window_and_a_memory_bar_none() {
        let mut config = Fake::default();
        let at = Address::new(0, 7, 0);
        config.function(at, 0x1b36, 0x0002, 0x078000, false);
        config.mem32(at, 0, 0x1000_0000, 0x1000);
        config.io(at, 1, 0x2000, 0x20);
        let w: &'static [Window] = Box::leak(Box::new([
            window(
                "mem",
                0,
                0x1000,
                At::Bar {
                    id: 0x1b36_0002,
                    index: 0,
                    bar: 0,
                },
            ),
            window(
                "io",
                0,
                0x20,
                At::Bar {
                    id: 0x1b36_0002,
                    index: 0,
                    bar: 1,
                },
            ),
        ]));
        // A class 0x07 function is refused: pretend it is a network one.
        config.words.insert((at, pci::CLASS), 0x0200_0000);
        let t = [record("both", w, &[])];
        let found = resolve_one(&t, &mut config).unwrap();
        let bases: Vec<u64> = found.table[0].windows.iter().map(|w| w.base).collect();
        assert_eq!(bases, [0x1000_0000, 0x2000 + 0x3eff_0000]);
    }

    #[test]
    fn only_a_table_that_names_places_needs_resolving() {
        let w: &'static [Window] = Box::leak(Box::new([window("a", 0x1000, 0x1000, At::Fixed)]));
        assert!(!needs(&[record("fixed", w, &[])]));
        assert!(!needs(crate::table::normal::TABLE));
        assert!(needs(crate::table::aws::TABLE));
    }

    #[test]
    fn the_walk_writes_nothing_and_shows_sizes_only_of_the_bars_the_table_measured() {
        let mut config = t4g();
        // The table names the ENA's BAR 0 alone.
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x4000,
            At::Bar {
                id: 0x1d0f_ec20,
                index: 0,
                bar: 0,
            },
        )]));
        let found = resolve_one(&[record("net", w, &[])], &mut config).unwrap();
        config.log.clear();
        let mut lines = Vec::new();
        list(&mut config, &PLATFORM, &found.measured, |l| {
            lines.push(l.to_string())
        });
        assert!(config.log.is_empty(), "the list writes nothing");
        assert_eq!(
            lines,
            [
                "pci 00:00.0 1d0f:0200 rev 05 class 060000",
                "pci 00:01.0 1d0f:8250 rev 05 class 070003 bar0 0x8000c000+?",
                "pci 00:04.0 1d0f:8061 rev 05 class 010802 bar0 0x80008000+?",
                "pci 00:05.0 1d0f:ec20 rev 05 class 020000 bar0 0x80004000+0x4000 msix 9 bir 0 table 0x2000 pba 0x3000",
                "pci 00:1f.0 1d0f:8061 rev 05 class 010802 bar0 0x80000000+?",
            ]
        );
    }

    /// Fails under `break-measure-twice`.
    #[test]
    fn a_bar_is_measured_once_however_many_windows_name_it_and_no_other_is_touched() {
        let mut config = t4g();
        let at = At::Bar {
            id: 0x1d0f_ec20,
            index: 0,
            bar: 0,
        };
        let w: &'static [Window] = Box::leak(Box::new([
            window("a", 0, 0x1000, at),
            window("b", 0x1000, 0x1000, at),
        ]));
        config.log.clear();
        resolve_one(&[record("net", w, &[])], &mut config).unwrap();
        let ones = config
            .log
            .iter()
            .filter(|(_, off, v)| *off == pci::BAR0 && *v == 0xFFFF_FFFF)
            .count();
        assert_eq!(ones, 1);
        // Only the ENA's function was written to; the disks and the console were left alone.
        assert!(config.log.iter().all(|(at, _, _)| *at == ENA));
    }

    /// Fails under `break-no-enable`.
    #[test]
    fn the_function_a_window_names_gets_memory_decoding_and_bus_mastering() {
        let mut config = t4g();
        config.words.insert((ENA, pci::COMMAND), 0);
        let w: &'static [Window] = Box::leak(Box::new([window(
            "regs",
            0,
            0x1000,
            At::Bar {
                id: 0x1d0f_ec20,
                index: 0,
                bar: 0,
            },
        )]));
        resolve_one(&[record("net", w, &[])], &mut config).unwrap();
        assert_eq!(
            config.words[&(ENA, pci::COMMAND)],
            pci::MEMORY | pci::BUS_MASTER | pci::INTX_DISABLE
        );
        // The other functions are as the firmware left them.
        assert_eq!(
            config.words[&(pci::Address::new(0, 4, 0), pci::COMMAND)],
            0x0006
        );
    }

    #[test]
    fn the_walk_shows_the_msix_capability() {
        let mut config = t4g();
        // MSI-X with 9 vectors at 0x50: the table in BAR 4 at 0, the pending array at 0x1000.
        config.words.insert((ENA, pci::CAPABILITIES), 0x50);
        config.words.insert((ENA, 0x50), 0x0008_0011);
        config.words.insert((ENA, 0x54), 0x4);
        config.words.insert((ENA, 0x58), 0x1004);
        let mut lines = Vec::new();
        list(&mut config, &PLATFORM, &Measured::default(), |l| {
            lines.push(l.to_string())
        });
        assert!(
            lines[3].ends_with("msix 9 bir 4 table 0x0 pba 0x1000"),
            "{}",
            lines[3]
        );
    }

    /// The hint first, the other functions in the order of the walk after it, those another
    /// record holds never, four at most.
    #[test]
    fn the_moving_record_tries_the_hint_first_and_no_function_another_record_holds() {
        let list = |hint, found, held: &[u8]| {
            let (list, count) = order(hint, found, |i| held.contains(&i));
            list[..count].to_vec()
        };
        assert_eq!(list(1, 3, &[]), [1, 0, 2]);
        assert_eq!(list(1, 3, &[0]), [1, 2]);
        assert_eq!(list(1, 9, &[]), [1, 0, 2, 3]);
        assert_eq!(list(0, 1, &[]), [0]);
    }

    /// The t4g's two volumes: the moving record has a place over each, the hint's first, and the
    /// further one is not turned on.
    #[test]
    fn the_places_of_the_data_volume_are_its_function_and_then_the_other() {
        let named: &'static [Record] = Box::leak(Box::new([crate::table::aws::DATADISK]));
        let mut fake = t4g();
        let platform = Platform {
            optional: &["datadisk"],
            ..PLATFORM
        };
        let store: &'static mut Store = Box::leak(Box::new(Store::EMPTY));
        let found = resolve(named, &platform, &mut fake, store).unwrap();
        let written = fake.log.len();
        let spare = Box::leak(Box::new([Spare::EMPTY; MAX_CANDIDATES - 1]));
        let mut measured = found.measured;
        let made = places(
            named,
            found.table,
            &platform,
            &mut fake,
            spare,
            &mut measured,
            found.moved,
        )
        .unwrap();
        assert_eq!((made.count, &made.index[..2]), (2, &[1u8, 0][..]));
        let bar = |k: usize| made.tables[k][0].windows[0].base;
        assert_eq!((bar(0), bar(1)), (0x8000_0000, 0x8000_8000));
        assert_ne!(
            made.tables[0][0].bindings[0].line,
            made.tables[1][0].bindings[0].line
        );
        // The further function is measured and not turned on: its command word ends as the
        // firmware left it, and no write is the one of `pci::enable`.
        let root = Address::new(0, 4, 0);
        let writes: Vec<u32> = fake.log[written..]
            .iter()
            .filter(|w| w.0 == root && w.1 == pci::COMMAND)
            .map(|w| w.2)
            .collect();
        assert!(
            writes.iter().all(|w| w & pci::INTX_DISABLE == 0),
            "{writes:?}"
        );
        assert_eq!(fake.words[&(root, pci::COMMAND)], 0x0006);
    }

    /// The function at the hint has a BAR under the window: the record is placed at the next
    /// function. With no function at the hint it is left out, as before.
    #[test]
    fn a_hint_that_cannot_be_placed_gives_way_to_the_next_function() {
        let named: &'static [Record] = Box::leak(Box::new([crate::table::aws::DATADISK]));
        let platform = Platform {
            optional: &["datadisk"],
            ..PLATFORM
        };
        let mut fake = t4g();
        fake.mem32(Address::new(0, 0x1f, 0), 0, 0x8000_0000, 0x1000);
        let store: &'static mut Store = Box::leak(Box::new(Store::EMPTY));
        let found = resolve(named, &platform, &mut fake, store).unwrap();
        assert_eq!(found.moved, Some(0));
        assert_eq!(found.table[0].windows[0].base, 0x8000_8000);
    }

    /// The disk service and init read one kind byte and one exit code.
    #[test]
    fn init_and_the_disk_service_share_the_bit_and_the_exit_code() {
        assert_eq!(MORE, nvme_blk::MORE);
        assert_eq!(NOT_THIS_VOLUME, nvme_blk::NOT_THIS_VOLUME);
    }

    /// The bound of the search counts from the first start on the scale of the counter: a start
    /// far from counter zero, at 62.5 MHz, and a move never ends the search (stafeto#431).
    #[test]
    fn the_search_ends_after_its_bound_from_the_first_start() {
        const HZ: u64 = 62_500_000;
        let ns = |ticks: u64| ticks * (1_000_000_000 / HZ);
        let began = 1_000 * HZ;
        let start = Some(SearchStart::at(began));
        let failed = Some(6);
        let ends = |code, has_next, after_s: u64| {
            search_ends(start, code, has_next, began + after_s * HZ, ns)
        };
        assert!(!ends(failed, true, 16));
        assert!(!ends(failed, true, 119));
        assert!(ends(failed, true, 120));
        assert!(!ends(Some(NOT_THIS_VOLUME), true, 1_000));
        assert!(ends(Some(NOT_THIS_VOLUME), false, 120));
        assert!(!search_ends(None, failed, true, began, ns));
    }
}
