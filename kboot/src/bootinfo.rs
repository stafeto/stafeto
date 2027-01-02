// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the kernel needs from the device tree at boot: RAM, reserved ranges,
//! the boot image (initrd), the early console, the interrupt controller and
//! the PSCI conduit, the CPUs.

use crate::fdt::{Event, Fdt, FdtError, MAX_DEPTH, be32, be64};

/// The bytes at the start of each redistributor region of a GICv3 that the
/// kernel maps and searches for the redistributor of each CPU it starts
/// (spec 9): two frames of 128
/// KiB, or one of 256 KiB with vLPIs, for each of MAX_CPUS CPUs.
pub const REDISTRIBUTOR_WINDOW: u64 = if cfg!(feature = "break-redist-window") {
    0x20_0000
} else {
    MAX_CPUS as u64 * 0x4_0000
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub base: u64,
    pub size: u64,
}

impl Region {
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }
}

/// How PSCI calls reach the firmware (`/psci` `method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsciConduit {
    None,
    Hvc,
    Smc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootInfoError {
    Fdt(FdtError),
    BadReg,
    BadInitrd,
    TooManyRegions,
    NoMemory,
}

impl From<FdtError> for BootInfoError {
    fn from(e: FdtError) -> Self {
        BootInfoError::Fdt(e)
    }
}

/// A fixed-capacity list, since the kernel has no allocator at this point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionList<const N: usize> {
    items: [Region; N],
    len: usize,
}

impl<const N: usize> RegionList<N> {
    pub const fn new() -> Self {
        Self {
            items: [Region { base: 0, size: 0 }; N],
            len: 0,
        }
    }

    pub fn push(&mut self, r: Region) -> Result<(), BootInfoError> {
        // `>=` lets the compiler see the index in range: no check of its own
        // in the nine places `push` is inlined.
        if self.len >= N {
            return Err(BootInfoError::TooManyRegions);
        }
        self.items[self.len] = r;
        self.len += 1;
        Ok(())
    }

    pub fn as_slice(&self) -> &[Region] {
        &self.items[..self.len]
    }
}

impl<const N: usize> Default for RegionList<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The RAM regions a device tree names, at most (`BootInfo::memory`,
/// `kcore::window::Forbidden`).
pub const MEMORY_REGIONS: usize = 8;

/// The regions of the interrupt controller's node, at most (`Gic::regs`,
/// `kcore::window::Forbidden`).
pub const GIC_REGIONS: usize = 8;

/// The architecture of the interrupt controller, from its node's
/// `compatible` (spec 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GicVersion {
    /// `arm,cortex-a15-gic` or `arm,gic-400`.
    V2,
    /// `arm,gic-v3`.
    V3,
}

/// The interrupt controller's node (spec 9): its version and every region
/// of its `reg` in the node's order, at least two. A GICv2 has the
/// distributor, the CPU interface, then maybe the virtual interface
/// control and the virtual CPU interface; a GICv3 has the distributor,
/// the redistributor regions (`#redistributor-regions` of them, one without
/// the property), then maybe the GICv2 CPU interface, the
/// virtual interface control and the virtual CPU interface. Child nodes
/// (MSI frames, ITS) are other nodes and not part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gic {
    pub version: GicVersion,
    pub regs: RegionList<GIC_REGIONS>,
    /// The redistributor regions of a GICv3 among `regs`, after the
    /// distributor; 0 for a GICv2.
    pub redistributors: usize,
}

impl Gic {
    /// The blocks the kernel maps: those of `mapped`, and on a GICv3 the
    /// windows of the further redistributor regions.
    pub fn blocks(&self) -> impl Iterator<Item = Region> + '_ {
        let further = self.redistributor_windows().skip(1);
        self.mapped().into_iter().chain(further)
    }

    /// The first REDISTRIBUTOR_WINDOW bytes of each redistributor region of
    /// a GICv3, in the node's order; none for a GICv2.
    pub fn redistributor_windows(&self) -> impl Iterator<Item = Region> + '_ {
        let regions = self.regs.as_slice().iter().skip(1);
        regions.take(self.redistributors).map(|r| Region {
            base: r.base,
            size: r.size.min(REDISTRIBUTOR_WINDOW),
        })
    }

    /// The two blocks the kernel maps and drives: the distributor, and the
    /// CPU interface of a GICv2 or the first REDISTRIBUTOR_WINDOW bytes of
    /// the first redistributor region of a GICv3.
    pub fn mapped(&self) -> [Region; 2] {
        let &[dist, second, ..] = self.regs.as_slice() else {
            fail_here!("a GIC node has its distributor and a second block");
        };
        let cpu = match self.version {
            GicVersion::V2 => second,
            GicVersion::V3 => Region {
                base: second.base,
                size: second.size.min(REDISTRIBUTOR_WINDOW),
            },
        };
        [dist, cpu]
    }
}

/// The ITS node (`arm,gic-v3-its`) under a GICv3 (spec 9): its register
/// frames, the control frame and the translation frame after it, and its
/// `phandle`, which the `msi-map` of a PCI host names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Its {
    pub regs: Region,
    pub phandle: Option<u32>,
}

/// The `msi-map` entries of the PCI hosts the kernel keeps, at most.
pub const MSI_MAP_ENTRIES: usize = 8;

/// One entry of a PCI host's `msi-map`: the requester IDs
/// `rid_base..rid_base + length` of PCI segment `segment` reach the MSI
/// controller `phandle` as DeviceIDs from `msi_base` on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiMapEntry {
    pub segment: u32,
    pub rid_base: u32,
    pub phandle: u32,
    pub msi_base: u32,
    pub length: u32,
}

impl MsiMapEntry {
    const EMPTY: MsiMapEntry = MsiMapEntry {
        segment: 0,
        rid_base: 0,
        phandle: 0,
        msi_base: 0,
        length: 0,
    };

    /// The DeviceID of the requester ID `rid` (16 bits) of `segment`, when
    /// this entry maps it.
    pub fn device_id(&self, segment: u32, rid: u32) -> Option<u32> {
        let at = rid.checked_sub(self.rid_base)?;
        (self.segment == segment && at < self.length).then(|| self.msi_base + at)
    }
}

/// The CPUs the kernel starts at most (`CpuList`).
pub const MAX_CPUS: usize = 32;

/// The affinity fields of an MPIDR_EL1 value: Aff3 to Aff0, the bits a
/// `/cpus` node's `reg` holds.
pub const MPIDR_AFFINITY: u64 = 0xFF_00FF_FFFF;

/// The MPIDR of each enabled `/cpus/cpu@N` node, in the tree's order, at
/// most MAX_CPUS; further nodes are left out and counted (`dropped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuList {
    mpidr: [u64; MAX_CPUS],
    len: usize,
    dropped: usize,
}

impl CpuList {
    pub const fn new() -> Self {
        Self {
            mpidr: [0; MAX_CPUS],
            len: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, mpidr: u64) {
        if self.as_slice().contains(&mpidr) {
        } else if self.len < MAX_CPUS {
            self.mpidr[self.len] = mpidr;
            self.len += 1;
        } else {
            self.dropped += 1;
        }
    }

    /// The nodes past the end of the list.
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    pub fn as_slice(&self) -> &[u64] {
        &self.mpidr[..self.len]
    }
}

impl Default for CpuList {
    fn default() -> Self {
        Self::new()
    }
}

/// The most bytes of `/chosen/rng-seed` the kernel keeps for init.
pub const SEED_MAX: usize = 64;

/// The bytes of the identity seed of `/chosen/stafeto,identity-seed` (stafeto-design
/// tasks/2026-12-22-vpn-keys-decision.md, section 1): one X25519 private key before clamping.
pub const IDENTITY_BYTES: usize = 32;

/// The names of the properties that hold a seed (`/chosen/rng-seed` and the identity seed):
/// before init gets its copy of the tree the kernel clears every value of these names
/// (`fdt::clear_values`), the ones it took and any further one a tree may hold.
pub const SEED_PROPERTIES: [&str; 2] = ["rng-seed", "stafeto,identity-seed"];

/// The most identity-seed properties the parser records (`BootInfo::identity_copies`).
#[cfg(feature = "identity")]
pub const IDENTITY_COPIES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    pub memory: RegionList<MEMORY_REGIONS>,
    pub reserved: RegionList<16>,
    /// Reserved regions marked `no-map`: never allocated and never mapped.
    pub no_map: RegionList<8>,
    pub initrd: Option<Region>,
    /// The value of `/chosen/rng-seed` as a range of the device tree blob
    /// (`base` is the offset in the blob), None when the property is
    /// missing or empty. The kernel copies up to `SEED_MAX` bytes of it
    /// and clears the whole range (spec 13.3).
    pub seed: Option<Region>,
    /// Every `/chosen/stafeto,identity-seed` property of the tree, whatever its length (at
    /// most `IDENTITY_COPIES`, more is `identity_bad`): the kernel clears all of them. A
    /// well-formed tree has none, or one of exactly `IDENTITY_BYTES`.
    #[cfg(feature = "identity")]
    pub identity_copies: RegionList<IDENTITY_COPIES>,
    /// The value of `/chosen/stafeto,identity-failed`: the loader found a TPM and could not
    /// derive an identity from it, and says why (a code of the loader's). None when the tree
    /// does not say, or when the property is malformed (then `identity_bad`).
    #[cfg(feature = "identity")]
    pub identity_failed: Option<u32>,
    /// The identity properties are malformed: a seed of another length, more than one seed, a
    /// failure code that is not 4 bytes, or more than one failure code. The kernel reads this
    /// as a failure, never as no identity.
    #[cfg(feature = "identity")]
    pub identity_bad: bool,
    pub uart_pl011: Option<Region>,
    /// The first 16550 node, the console of a machine without a PL011
    /// (the loader writes it from the SPCR).
    pub uart_16550: Option<Uart16550>,
    /// The first enabled node of an interrupt controller the kernel knows.
    pub gic: Option<Gic>,
    pub psci: PsciConduit,
    /// `stafeto.panic=reset` in `/chosen/bootargs`: a panic, and the exit of init that asks to power
    /// off, end in PSCI SYSTEM_RESET with no SYSTEM_OFF at all, so that a machine whose firmware halts after an off (the Raspberry Pi 5
    /// waits for its power button) boots again. The firmware takes the argument from the
    /// command line file the boot configuration names.
    pub panic_reset: bool,
    /// `stafeto.watchdog=off` in `/chosen/bootargs`: the call `watchdog` arms
    /// nothing, so a debugger can stop the machine.
    pub watchdog_off: bool,
    /// The planted hang of a probe of the board (stafeto#1905), from `stafeto.hold=` in
    /// `/chosen/bootargs`: 1 for `obj`, 3 for `psci`, 0 with neither.
    #[cfg(feature = "hold-cpu-probe")]
    pub probe_hold: u8,
    pub cpus: CpuList,
    /// The first enabled ITS node (spec 9).
    pub its: Option<Its>,
    msi_map: [MsiMapEntry; MSI_MAP_ENTRIES],
    msi_entries: usize,
}

impl BootInfo {
    /// The `msi-map` entries that name the ITS, in the tree's order.
    pub fn msi_map(&self) -> impl Iterator<Item = &MsiMapEntry> {
        let phandle = self.its.and_then(|its| its.phandle);
        self.msi_map[..self.msi_entries]
            .iter()
            .filter(move |e| Some(e.phandle) == phandle)
    }

    /// The DeviceID the ITS sees for the requester ID `rid`, PCI segment
    /// in bits 31..16 and bus, device, function below, from the `msi-map`
    /// (spec 9). None when no entry maps it.
    pub fn device_id(&self, rid: u32) -> Option<u32> {
        self.msi_map()
            .find_map(|e| e.device_id(rid >> 16, rid & 0xFFFF))
    }

    /// The largest DeviceID any entry can give, the size of the flat table
    /// of devices the ITS needs.
    pub fn max_device_id(&self) -> Option<u32> {
        self.msi_map()
            .filter(|e| e.length > 0)
            .map(|e| e.msi_base + (e.length - 1))
            .max()
    }
}

#[derive(Debug, Clone, Copy)]
struct Cells {
    address: u32,
    size: u32,
}

/// Devicetree specification defaults when a node has no `#address-cells` or `#size-cells`.
const DEFAULT_CELLS: Cells = Cells {
    address: 2,
    size: 1,
};

/// Properties of one node, collected until its end, when the node is classified.
#[derive(Debug, Clone, Copy)]
struct Node<'a> {
    name: &'a str,
    child_cells: Cells,
    compatible: &'a [u8],
    reg: &'a [u8],
    /// `#redistributor-regions` of a GICv3; 1 without the property.
    redistributor_regions: u32,
    /// `ranges` of a bus: None without the property, empty for an identity map.
    ranges: Option<&'a [u8]>,
    device_type: &'a [u8],
    status: &'a [u8],
    method: &'a [u8],
    phandle: Option<u32>,
    msi_map: &'a [u8],
    pci_domain: u32,
    initrd_start: Option<u64>,
    initrd_end: Option<u64>,
    bootargs: &'a [u8],
    no_map: bool,
    rng_seed: Option<Region>,
    #[cfg(feature = "identity")]
    identity_copies: RegionList<IDENTITY_COPIES>,
    #[cfg(feature = "identity")]
    identity_failed: Option<u32>,
    #[cfg(feature = "identity")]
    identity_failed_seen: bool,
    #[cfg(feature = "identity")]
    identity_bad: bool,
}

impl<'a> Node<'a> {
    fn new(name: &'a str) -> Self {
        Self {
            name,
            child_cells: DEFAULT_CELLS,
            compatible: &[],
            reg: &[],
            redistributor_regions: 1,
            ranges: None,
            device_type: &[],
            status: &[],
            method: &[],
            phandle: None,
            msi_map: &[],
            pci_domain: 0,
            initrd_start: None,
            initrd_end: None,
            bootargs: &[],
            no_map: false,
            rng_seed: None,
            #[cfg(feature = "identity")]
            identity_copies: RegionList::new(),
            #[cfg(feature = "identity")]
            identity_failed: None,
            #[cfg(feature = "identity")]
            identity_failed_seen: false,
            #[cfg(feature = "identity")]
            identity_bad: false,
        }
    }

    fn enabled(&self) -> bool {
        self.status.is_empty() || self.status == b"okay\0" || self.status == b"ok\0"
    }

    fn is_compatible(&self, wanted: &str) -> bool {
        self.compatible
            .split(|&b| b == 0)
            .any(|s| s == wanted.as_bytes())
    }

    /// The version of a GIC node the kernel drives (spec 9); None for any
    /// other node.
    fn gic_version(&self) -> Option<GicVersion> {
        if self.is_compatible("arm,cortex-a15-gic") || self.is_compatible("arm,gic-400") {
            Some(GicVersion::V2)
        } else if self.is_compatible("arm,gic-v3") {
            Some(GicVersion::V3)
        } else {
            None
        }
    }

    fn named(&self, base: &str) -> bool {
        self.name == base
            || self
                .name
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('@'))
    }
}

/// Cell `i` of a four-cell entry of a property.
fn word(entry: &[u8; 16], i: usize) -> u32 {
    u32::from_be_bytes([
        entry[4 * i],
        entry[4 * i + 1],
        entry[4 * i + 2],
        entry[4 * i + 3],
    ])
}

/// A 32- or 64-bit property value.
fn number(value: &[u8]) -> Option<u64> {
    match value.len() {
        4 => be32(value, 0).ok().map(u64::from),
        8 => be64(value, 0).ok(),
        _ => None,
    }
}

struct RegIter<'a> {
    data: &'a [u8],
    cells: Cells,
    off: usize,
}

impl<'a> RegIter<'a> {
    fn new(data: &'a [u8], cells: Cells) -> Result<Self, BootInfoError> {
        if cells.address == 0 || cells.address > 2 || cells.size > 2 {
            return Err(BootInfoError::BadReg);
        }
        let entry = 4 * (cells.address + cells.size) as usize;
        if !data.len().is_multiple_of(entry) {
            return Err(BootInfoError::BadReg);
        }
        Ok(Self {
            data,
            cells,
            off: 0,
        })
    }

    fn read(&mut self, n: u32) -> Result<u64, BootInfoError> {
        let v = match n {
            0 => 0,
            1 => u64::from(be32(self.data, self.off)?),
            _ => be64(self.data, self.off)?,
        };
        self.off += 4 * n as usize;
        Ok(v)
    }
}

impl Iterator for RegIter<'_> {
    type Item = Result<Region, BootInfoError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.off >= self.data.len() {
            return None;
        }
        let base = self.read(self.cells.address);
        let size = self.read(self.cells.size);
        Some(match (base, size) {
            (Ok(base), Ok(size)) => Ok(Region { base, size }),
            _ => Err(BootInfoError::BadReg),
        })
    }
}

/// Whether the command line `args` (a string property: words apart by white space, ending in 0)
/// holds the word `wanted`.
fn has_argument(args: &[u8], wanted: &str) -> bool {
    args.split(|&b| b.is_ascii_whitespace() || b == 0)
        .any(|word| word == wanted.as_bytes())
}

/// `region`, an address of a node at `depth` in the space of its parent, as
/// the CPUs see it: through the `ranges` of each bus on the way up, the
/// nearest first. A bus with no `ranges` property, and the root, leave the
/// address as it is; a bus whose `ranges` hold no entry for it is an error.
/// `stack[k]` is the node at depth `k`, the root at 1.
fn translate(
    stack: &[Node<'_>],
    depth: usize,
    mut region: Region,
) -> Result<Region, BootInfoError> {
    for k in (2..depth).rev() {
        let bus = &stack[k];
        let Some(ranges) = bus.ranges else { continue };
        if ranges.is_empty() {
            continue;
        }
        let child = bus.child_cells;
        let parent = stack[k - 1].child_cells.address;
        if child.address == 0 || child.address > 2 || parent == 0 || parent > 2 || child.size > 2 {
            return Err(BootInfoError::BadReg);
        }
        let entry = 4 * (child.address + parent + child.size) as usize;
        if !ranges.len().is_multiple_of(entry) {
            return Err(BootInfoError::BadReg);
        }
        let mut found = None;
        for e in ranges.chunks_exact(entry) {
            let cell = |from: u32, n: u32| -> Result<u64, BootInfoError> {
                let at = 4 * from as usize;
                match n {
                    1 => Ok(u64::from(be32(e, at)?)),
                    _ => Ok(be64(e, at)?),
                }
            };
            let from = cell(0, child.address)?;
            let to = cell(child.address, parent)?;
            let len = match child.size {
                0 => 0,
                n => cell(child.address + parent, n)?,
            };
            let covered = region.base >= from
                && region
                    .end()
                    .checked_sub(from)
                    .is_some_and(|reach| reach <= len);
            if covered {
                found = to.checked_add(region.base - from);
                break;
            }
        }
        // An address that wraps, or an end above the 48 bits of output address, is no device.
        let base = found.ok_or(BootInfoError::BadReg)?;
        if base
            .checked_add(region.size)
            .is_none_or(|end| end > 1 << 48)
        {
            return Err(BootInfoError::BadReg);
        }
        region.base = base;
    }
    Ok(region)
}

/// The first region of the `reg` of a device node, in the CPUs' address
/// space.
fn first_region(
    stack: &[Node<'_>],
    depth: usize,
    cells: Cells,
) -> Result<Option<Region>, BootInfoError> {
    RegIter::new(stack[depth].reg, cells)?
        .next()
        .transpose()?
        .map(|r| translate(stack, depth, r))
        .transpose()
}

fn classify(
    stack: &[Node<'_>],
    depth: usize,
    cells: Cells,
    info: &mut BootInfo,
) -> Result<(), BootInfoError> {
    let node = &stack[depth];
    let parent = if depth >= 2 {
        stack[depth - 1].name
    } else {
        ""
    };
    let top = depth == 2;
    if node.device_type == b"memory\0" || (top && node.named("memory")) {
        for r in RegIter::new(node.reg, cells)? {
            info.memory.push(r?)?;
        }
    }
    if depth == 3 && parent == "reserved-memory" && node.enabled() {
        for r in RegIter::new(node.reg, cells)? {
            let r = r?;
            info.reserved.push(r)?;
            if node.no_map {
                info.no_map.push(r)?;
            }
        }
    }
    if top && node.name == "chosen" {
        // Only a start or only an end is no initrd, as Linux takes it; the
        // kernel then stops with "no boot image" (spec 3.3).
        info.initrd = match (node.initrd_start, node.initrd_end) {
            (Some(s), Some(e)) if e > s => Some(Region {
                base: s,
                size: e - s,
            }),
            (Some(s), Some(e)) if e < s => return Err(BootInfoError::BadInitrd),
            _ => None,
        };
    }
    if top && node.name == "chosen" {
        info.seed = node.rng_seed;
        #[cfg(feature = "identity")]
        {
            info.identity_copies = node.identity_copies;
            info.identity_failed = node.identity_failed;
            info.identity_bad = node.identity_bad;
        }
        info.panic_reset = has_argument(node.bootargs, "stafeto.panic=reset");
        info.watchdog_off = has_argument(node.bootargs, "stafeto.watchdog=off");
        #[cfg(feature = "hold-cpu-probe")]
        {
            info.probe_hold = if has_argument(node.bootargs, "stafeto.hold=obj") {
                1
            } else if has_argument(node.bootargs, "stafeto.hold=psci") {
                3
            } else {
                0
            };
        }
    }
    if top && node.named("psci") {
        info.psci = match node.method {
            b"hvc\0" => PsciConduit::Hvc,
            b"smc\0" => PsciConduit::Smc,
            _ => PsciConduit::None,
        };
    }
    if !node.enabled() {
        return Ok(());
    }
    if depth == 3
        && parent == "cpus"
        && node.device_type == b"cpu\0"
        && let Some(r) = RegIter::new(node.reg, cells)?.next().transpose()?
    {
        info.cpus.push(r.base & MPIDR_AFFINITY);
    }
    if info.uart_pl011.is_none() && node.is_compatible("arm,pl011") {
        // A console that cannot be reached (no entry of the buses' `ranges` covers it) is left
        // out and the boot goes on without it: the next PL011 of the tree, or the 16550, serves.
        info.uart_pl011 = first_region(stack, depth, cells).ok().flatten();
    }
    if info.gic.is_none()
        && let Some(version) = node.gic_version()
    {
        let mut regs = RegionList::new();
        for r in RegIter::new(node.reg, cells)? {
            regs.push(translate(stack, depth, r?)?)?;
        }
        if regs.as_slice().len() < 2 {
            return Err(BootInfoError::BadReg);
        }
        let redistributors = match version {
            GicVersion::V2 => 0,
            GicVersion::V3 => node.redistributor_regions as usize,
        };
        if version == GicVersion::V3 && !(1..regs.as_slice().len()).contains(&redistributors) {
            return Err(BootInfoError::BadReg);
        }
        // The kernel maps each redistributor region: its base is a multiple of
        // 64 KiB (two regions never share a page), it has a size, ends inside
        // the physical addresses and lies apart from the regions before it.
        let all = regs.as_slice();
        for (i, r) in all.iter().enumerate().skip(1).take(redistributors) {
            let end = r.base.saturating_add(r.size);
            if r.base % 0x1_0000 != 0
                || r.size == 0
                || end > 1 << 48
                || all[..i]
                    .iter()
                    .any(|o| r.base < o.base.saturating_add(o.size) && o.base < end)
            {
                return Err(BootInfoError::BadReg);
            }
        }
        info.gic = Some(Gic {
            version,
            regs,
            redistributors,
        });
    }
    if info.its.is_none() && node.is_compatible("arm,gic-v3-its") {
        info.its = first_region(stack, depth, cells)?.map(|regs| Its {
            regs,
            phandle: node.phandle,
        });
    }
    // Four cells an entry: the RID base, the controller's phandle, the
    // first DeviceID and the length (`#msi-cells` 1).
    if !node.msi_map.len().is_multiple_of(16) {
        return Err(BootInfoError::BadReg);
    }
    for entry in node.msi_map.as_chunks::<16>().0 {
        if info.msi_entries == MSI_MAP_ENTRIES {
            return Err(BootInfoError::TooManyRegions);
        }
        info.msi_map[info.msi_entries] = MsiMapEntry {
            segment: node.pci_domain,
            rid_base: word(entry, 0),
            phandle: word(entry, 1),
            msi_base: word(entry, 2),
            length: word(entry, 3),
        };
        info.msi_entries += 1;
    }
    Ok(())
}

/// Collects boot information. `reg` is decoded with the parent's cell sizes;
/// the registers of the console, the interrupt controller and the ITS go
/// through the `ranges` of the buses above them (the SoC bus of the Raspberry
/// Pi 5 puts its devices at 0x10_0000_0000). RAM, reserved ranges and the CPUs
/// lie at the top of the tree.
pub fn parse(fdt: &Fdt<'_>) -> Result<BootInfo, BootInfoError> {
    let mut info = BootInfo {
        memory: RegionList::new(),
        reserved: RegionList::new(),
        no_map: RegionList::new(),
        initrd: None,
        seed: None,
        #[cfg(feature = "identity")]
        identity_copies: RegionList::new(),
        #[cfg(feature = "identity")]
        identity_failed: None,
        #[cfg(feature = "identity")]
        identity_bad: false,
        uart_pl011: None,
        uart_16550: None,
        gic: None,
        psci: PsciConduit::None,
        panic_reset: false,
        watchdog_off: false,
        #[cfg(feature = "hold-cpu-probe")]
        probe_hold: 0,
        cpus: CpuList::new(),
        its: None,
        msi_map: [MsiMapEntry::EMPTY; MSI_MAP_ENTRIES],
        msi_entries: 0,
    };
    let mut stack = [Node::new(""); MAX_DEPTH + 1];
    let mut depth = 0usize;
    let mut failure: Option<BootInfoError> = None;
    fdt.walk(|event| {
        if failure.is_some() {
            return;
        }
        match event {
            Event::BeginNode { name, depth: d } => {
                depth = d;
                stack[d] = Node::new(name);
            }
            Event::Prop { name, value } => {
                let node = &mut stack[depth];
                match name {
                    "#address-cells" => {
                        node.child_cells.address = be32(value, 0).unwrap_or(DEFAULT_CELLS.address)
                    }
                    "#size-cells" => {
                        node.child_cells.size = be32(value, 0).unwrap_or(DEFAULT_CELLS.size)
                    }
                    "compatible" => node.compatible = value,
                    "reg" => node.reg = value,
                    "#redistributor-regions" => {
                        node.redistributor_regions = be32(value, 0).unwrap_or(0)
                    }
                    "ranges" => node.ranges = Some(value),
                    "device_type" => node.device_type = value,
                    "status" => node.status = value,
                    "method" => node.method = value,
                    "phandle" | "linux,phandle" => node.phandle = number(value).map(|p| p as u32),
                    "msi-map" => node.msi_map = value,
                    "linux,pci-domain" => node.pci_domain = be32(value, 0).unwrap_or(0),
                    "linux,initrd-start" => node.initrd_start = number(value),
                    "linux,initrd-end" => node.initrd_end = number(value),
                    "bootargs" => node.bootargs = value,
                    "no-map" => node.no_map = true,
                    "rng-seed" if !value.is_empty() => {
                        node.rng_seed = Some(Region {
                            base: fdt.offset_of(value) as u64,
                            size: value.len() as u64,
                        })
                    }
                    #[cfg(feature = "identity")]
                    "stafeto,identity-seed" => {
                        // Every copy is recorded, so that the kernel clears it; a seed of
                        // another length, a second seed or one too many to record is bad.
                        let region = Region {
                            base: fdt.offset_of(value) as u64,
                            size: value.len() as u64,
                        };
                        if value.len() != IDENTITY_BYTES
                            || !node.identity_copies.as_slice().is_empty()
                            || node.identity_copies.push(region).is_err()
                        {
                            node.identity_bad = true;
                            // Still recorded when there is room: it is cleared all the same.
                            let _ = node.identity_copies.push(region);
                        }
                    }
                    #[cfg(feature = "identity")]
                    "stafeto,identity-failed" => {
                        if value.len() != 4 || node.identity_failed_seen {
                            node.identity_bad = true;
                        }
                        node.identity_failed_seen = true;
                        node.identity_failed = be32(value, 0).ok();
                    }
                    _ => {}
                }
            }
            Event::EndNode => {
                let cells = if depth >= 2 {
                    stack[depth - 1].child_cells
                } else {
                    DEFAULT_CELLS
                };
                if let Err(e) = classify(&stack, depth, cells, &mut info) {
                    failure = Some(e);
                }
                depth -= 1;
            }
        }
    })?;
    if let Some(e) = failure {
        return Err(e);
    }
    for (base, size) in fdt.reservations() {
        info.reserved.push(Region { base, size })?;
    }
    if info.memory.as_slice().is_empty() {
        return Err(BootInfoError::NoMemory);
    }
    // A 16550 node that cannot be read does not stop a machine that has a
    // PL011 for its console.
    info.uart_16550 = match probe::uart_16550(fdt) {
        Ok(u) => u,
        Err(_) if info.uart_pl011.is_some() => None,
        Err(e) => return Err(e),
    };
    Ok(info)
}

/// The room `kernel::boot::collect` keeps for what the boot itself holds:
/// the kernel image, the device tree, the boot image, then every reserved
/// region (3 + `BootInfo::reserved`). The kernel and the boot loader take the
/// number from here, so a loader that checks its own tree against the
/// kernel's limits cannot drift from them.
pub const BOOT_TAKEN: usize = 24;

/// The room for usable RAM regions: `memory` minus `taken` splits a region
/// at most once per taken range (`memmap::usable`, `Boot::usable`).
pub const USABLE_REGIONS: usize = 32;

mod probe;
pub use probe::{PCI_HOSTS, PciHost, PciHosts, Uart16550, pci_hosts, uart_16550};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fdt::Builder;

    fn info(blob: &[u8]) -> Result<BootInfo, BootInfoError> {
        parse(&Fdt::new(blob).unwrap())
    }

    const VIRT: &[u8] = include_bytes!("../tests/fixtures/virt.dtb");
    const VIRT_GICV3: &[u8] = include_bytes!("../tests/fixtures/virt-gicv3.dtb");
    const VIRT_ITS: &[u8] = include_bytes!("../tests/fixtures/virt-its.dtb");
    // Captured from an arm64 guest of Apple Virtualization.framework.
    const APPLE_VZ: &[u8] = include_bytes!("../tests/fixtures/apple-vz.dtb");
    const A64: &[u8] = include_bytes!("../tests/fixtures/a64-like.dtb");
    const NOCELLS: &[u8] = include_bytes!("../tests/fixtures/nocells.dtb");
    const NOMEM: &[u8] = include_bytes!("../tests/fixtures/nomem.dtb");
    const BADINITRD: &[u8] = include_bytes!("../tests/fixtures/badinitrd.dtb");
    // The parts of the Raspberry Pi 5 firmware's tree the boot reads (rpi5.dts).
    const RPI5: &[u8] = include_bytes!("../tests/fixtures/rpi5.dtb");

    fn region(base: u64, size: u64) -> Region {
        Region { base, size }
    }

    #[test]
    fn trees_without_cpu_nodes_list_none_and_apple_vz_lists_its_own() {
        assert!(info(VIRT).unwrap().cpus.as_slice().is_empty());
        let vz = info(APPLE_VZ).unwrap().cpus;
        assert!(!vz.as_slice().is_empty() && vz.as_slice().len() <= MAX_CPUS);
    }

    #[test]
    fn cpus_come_in_the_trees_order_without_repeats_and_up_to_the_limit() {
        let mut tree = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
            .end()
            .begin("cpus")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[0]);
        // Four nodes that leave three CPUs, then one more than the list still
        // takes.
        let rest = 3..=MAX_CPUS as u32;
        for reg in [0x100u32, 0x101, 0x101, 0x1000_0102]
            .into_iter()
            .chain(rest.clone())
        {
            tree = tree
                .begin("cpu@0")
                .prop("device_type", b"cpu\0")
                .cells("reg", &[reg])
                .end();
        }
        let blob = tree.end().end().finish();
        let cpus = info(&blob).unwrap().cpus;
        let first = [0x100u64, 0x101, 0x102];
        let kept = first.into_iter().chain(rest.map(u64::from)).take(MAX_CPUS);
        assert_eq!(
            cpus.as_slice(),
            kept.collect::<Vec<_>>(),
            "the repeat and the part above the affinity fields are gone, and the list stops at {MAX_CPUS}"
        );
        assert_eq!(cpus.dropped(), 1, "the node past the list is counted");
    }

    #[test]
    fn virt_memory() {
        assert_eq!(
            info(VIRT).unwrap().memory.as_slice(),
            [region(0x4000_0000, 0x2000_0000)]
        );
    }

    #[test]
    fn virt_devices_skip_disabled_nodes() {
        let i = info(VIRT).unwrap();
        assert_eq!(i.uart_pl011, Some(region(0x0900_0000, 0x1000)));
        let gic = i.gic.unwrap();
        assert_eq!(gic.version, GicVersion::V2);
        assert_eq!(
            gic.regs.as_slice(),
            [region(0x0800_0000, 0x1_0000), region(0x0801_0000, 0x1_0000)]
        );
        assert_eq!(
            gic.mapped(),
            [gic.regs.as_slice()[0], gic.regs.as_slice()[1]]
        );
    }

    #[test]
    fn virt_initrd_psci_and_reservations() {
        let i = info(VIRT).unwrap();
        assert_eq!(i.initrd, Some(region(0x4800_0000, 0x1000)));
        assert_eq!(i.psci, PsciConduit::Hvc);
        assert_eq!(i.reserved.as_slice(), [region(0x4800_0000, 0x1000)]);
    }

    #[test]
    fn rpi5_devices_are_found_through_the_ranges_of_the_soc_bus() {
        let i = info(RPI5).unwrap();
        // The disabled RP1 UART comes first in the file's order of buses but
        // is skipped; the console is the SoC's PL011.
        assert_eq!(i.uart_pl011, Some(region(0x10_7d00_1000, 0x200)));
        let gic = i.gic.unwrap();
        assert_eq!(gic.version, GicVersion::V2);
        assert_eq!(
            gic.regs.as_slice(),
            [
                region(0x10_7fff_9000, 0x1000),
                region(0x10_7fff_a000, 0x2000),
                region(0x10_7fff_c000, 0x2000),
                region(0x10_7fff_e000, 0x2000),
            ]
        );
        assert_eq!(
            gic.mapped(),
            [
                region(0x10_7fff_9000, 0x1000),
                region(0x10_7fff_a000, 0x2000)
            ]
        );
    }

    #[test]
    fn the_panic_action_comes_from_the_command_line() {
        let tree = |args: &[u8]| {
            Builder::new()
                .begin("")
                .cells("#address-cells", &[2])
                .cells("#size-cells", &[2])
                .begin("memory@0")
                .prop("device_type", b"memory\0")
                .cells("reg", &[0, 0, 0, 0x100_0000])
                .end()
                .begin("chosen")
                .prop("bootargs", args)
                .end()
                .end()
                .finish()
        };
        assert!(
            !info(&tree(b"console=ttyAMA10,115200\0"))
                .unwrap()
                .panic_reset
        );
        assert!(
            info(&tree(b"quiet stafeto.panic=reset\0"))
                .unwrap()
                .panic_reset
        );
        assert!(info(&tree(b"stafeto.panic=reset\0")).unwrap().panic_reset);
        // A line end or a tab after the word is white space.
        assert!(
            info(&tree(b"quiet stafeto.panic=reset\n\0"))
                .unwrap()
                .panic_reset
        );
        assert!(
            info(&tree(b"stafeto.panic=reset\tquiet\0"))
                .unwrap()
                .panic_reset
        );
        // Only the whole word counts.
        assert!(
            !info(&tree(b"xstafeto.panic=reset stafeto.panic=resets\0"))
                .unwrap()
                .panic_reset
        );
        assert!(!info(&tree(b"\0")).unwrap().panic_reset);
        let off = info(&tree(b"quiet stafeto.watchdog=off\0")).unwrap();
        assert!(off.watchdog_off && !off.panic_reset);
        assert!(
            !info(&tree(b"stafeto.watchdog=offf\0"))
                .unwrap()
                .watchdog_off
        );
        assert!(!info(VIRT).unwrap().watchdog_off);
        assert!(!info(VIRT).unwrap().panic_reset);
    }

    #[test]
    fn rpi5_memory_reservations_and_cpus() {
        let i = info(RPI5).unwrap();
        assert_eq!(i.memory.as_slice(), [region(0, 0x3fc0_0000)]);
        assert_eq!(i.psci, PsciConduit::Smc);
        assert!(i.panic_reset);
        assert_eq!(i.cpus.as_slice(), [0, 0x100, 0x200, 0x300]);
        assert_eq!(i.initrd, Some(region(0x0800_0000, 0x40_0000)));
        // The BL31 region, the bootloader's configuration (above RAM; the
        // disabled node with no size is left out) and the memreserve of the
        // VideoCore, in the tree's order, the memreserve last.
        assert_eq!(
            i.reserved.as_slice(),
            [
                region(0, 0x8_0000),
                region(0x3fd1_9ac0, 0x3d),
                region(0x3fc0_0000, 0x40_0000),
            ]
        );
        assert_eq!(
            i.no_map.as_slice(),
            [region(0, 0x8_0000), region(0x3fd1_9ac0, 0x3d)]
        );
    }

    /// A tree whose SoC bus `ranges` cover 0x1000 bytes at child address 0.
    fn soc_tree(ranges: Option<&[u32]>, reg: &[u32]) -> Vec<u8> {
        let mut soc = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@0")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0, 0, 0x100_0000])
            .end()
            .begin("soc")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1]);
        soc = match ranges {
            Some(r) => soc.cells("ranges", r),
            None => soc,
        };
        soc.begin("serial@100")
            .prop("compatible", b"arm,pl011\0")
            .cells("reg", reg)
            .end()
            .end()
            .end()
            .finish()
    }

    /// The same bus with a GIC node of `reg` for the console.
    fn soc_gic_tree(ranges: Option<&[u32]>, reg: &[u32]) -> Vec<u8> {
        let mut soc = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@0")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0, 0, 0x100_0000])
            .end()
            .begin("soc")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1]);
        soc = match ranges {
            Some(r) => soc.cells("ranges", r),
            None => soc,
        };
        soc.begin("intc@100")
            .prop("compatible", b"arm,gic-400\0")
            .cells("reg", reg)
            .end()
            .end()
            .end()
            .finish()
    }

    #[test]
    fn a_bus_without_ranges_leaves_its_addresses_alone() {
        let blob = soc_tree(None, &[0x100, 0x20]);
        assert_eq!(info(&blob).unwrap().uart_pl011, Some(region(0x100, 0x20)));
    }

    #[test]
    fn empty_ranges_are_the_identity() {
        let blob = soc_tree(Some(&[]), &[0x100, 0x20]);
        assert_eq!(info(&blob).unwrap().uart_pl011, Some(region(0x100, 0x20)));
    }

    #[test]
    fn ranges_move_a_device_to_the_parents_space() {
        // child 0..0x1000 is parent 0x2_0000_0000.
        let blob = soc_tree(Some(&[0, 2, 0, 0x1000]), &[0x100, 0x20]);
        assert_eq!(
            info(&blob).unwrap().uart_pl011,
            Some(region(0x2_0000_0100, 0x20))
        );
    }

    #[test]
    fn a_console_outside_every_range_is_left_out_and_the_boot_goes_on() {
        let blob = soc_tree(Some(&[0, 2, 0, 0x1000]), &[0x1000, 0x20]);
        let i = info(&blob).unwrap();
        assert_eq!((i.uart_pl011, i.memory.as_slice().len()), (None, 1));
        let blob = soc_tree(Some(&[0, 2, 0, 0x1000]), &[0xff0, 0x20]);
        assert_eq!(info(&blob).unwrap().uart_pl011, None);
    }

    #[test]
    fn a_gic_outside_every_range_is_refused() {
        let blob = soc_gic_tree(Some(&[0, 2, 0, 0x1000]), &[0x1000, 0x20, 0x1100, 0x20]);
        assert_eq!(info(&blob), Err(BootInfoError::BadReg));
    }

    #[test]
    fn a_translated_address_that_wraps_or_leaves_48_bits_is_refused() {
        // The parent address 0xffff_ffff_ffff_ffff plus the offset wraps.
        let blob = soc_gic_tree(
            Some(&[0, 0xffff_ffff, 0xffff_ffff, 0x1000]),
            &[0x100, 0x20, 0x200, 0x20],
        );
        assert_eq!(info(&blob), Err(BootInfoError::BadReg));
        // The end of the region lies above 2^48.
        let blob = soc_gic_tree(Some(&[0, 0x1_0000, 0, 0x1000]), &[0x100, 0x20, 0x200, 0x20]);
        assert_eq!(info(&blob), Err(BootInfoError::BadReg));
        // The last address below 2^48 still passes.
        let blob = soc_gic_tree(
            Some(&[0, 0xffff, 0xffff_f000, 0x1000]),
            &[0x100, 0x20, 0x200, 0x20],
        );
        assert!(info(&blob).is_ok());
    }

    #[test]
    fn ranges_of_two_buses_add_up() {
        // soc: child 0 is parent 0x10_0000_0000; the bus in it: child 0 is 0x2000 of the soc.
        let blob = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@0")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0, 0, 0x100_0000])
            .end()
            .begin("soc")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .cells("ranges", &[0, 0x10, 0, 0x8000_0000])
            .begin("bus")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .cells("ranges", &[0, 0x2000, 0x100])
            .begin("serial@10")
            .prop("compatible", b"arm,pl011\0")
            .cells("reg", &[0x10, 0x20])
            .end()
            .end()
            .end()
            .end()
            .finish();
        assert_eq!(
            info(&blob).unwrap().uart_pl011,
            Some(region(0x10_0000_2010, 0x20))
        );
    }

    #[test]
    fn a_device_at_the_end_of_a_range_is_inside_it() {
        let blob = soc_tree(Some(&[0, 2, 0, 0x1000]), &[0xfe0, 0x20]);
        assert_eq!(
            info(&blob).unwrap().uart_pl011,
            Some(region(0x2_0000_0fe0, 0x20))
        );
    }

    #[test]
    fn a_bad_length_of_ranges_is_refused() {
        let blob = soc_gic_tree(Some(&[0, 2, 0]), &[0x100, 0x20, 0x200, 0x20]);
        assert_eq!(info(&blob), Err(BootInfoError::BadReg));
    }

    #[test]
    fn a64_like_tree_reads_bus_nodes_and_32bit_cells() {
        let i = info(A64).unwrap();
        assert_eq!(i.memory.as_slice(), [region(0x4000_0000, 0x8000_0000)]);
        assert_eq!(i.initrd, Some(region(0x4ff0_0000, 0x1_0000)));
        assert_eq!(i.psci, PsciConduit::Smc);
        assert_eq!(i.uart_pl011, None);
    }

    #[test]
    fn gic_node_keeps_every_reg() {
        let gic = info(A64).unwrap().gic.unwrap();
        assert_eq!(gic.version, GicVersion::V2);
        assert_eq!(
            gic.regs.as_slice(),
            [
                region(0x01c8_1000, 0x1000),
                region(0x01c8_2000, 0x2000),
                region(0x01c8_4000, 0x2000),
                region(0x01c8_6000, 0x2000)
            ]
        );
        assert_eq!(
            gic.mapped(),
            [region(0x01c8_1000, 0x1000), region(0x01c8_2000, 0x2000)]
        );
    }

    #[test]
    fn gicv3_node_gives_distributor_and_redistributors() {
        let i = info(VIRT_GICV3).unwrap();
        let gic = i.gic.unwrap();
        assert_eq!(gic.version, GicVersion::V3);
        assert_eq!(
            gic.regs.as_slice(),
            [
                region(0x0800_0000, 0x1_0000),
                region(0x080A_0000, 0xF6_0000)
            ]
        );
        assert_eq!(
            gic.mapped(),
            [
                region(0x0800_0000, 0x1_0000),
                region(0x080A_0000, REDISTRIBUTOR_WINDOW)
            ]
        );
        assert_eq!(i.uart_pl011, Some(region(0x0900_0000, 0x1000)));
        assert_eq!(i.psci, PsciConduit::Hvc);
    }

    #[test]
    fn a_gicv3_names_its_redistributor_regions() {
        let regs = [
            (0x0800_0000, 0x1_0000),
            (0x080A_0000, 0x4_0000),
            (0x0900_0000, 0x200_0000),
        ];
        let tree = |count: u32| {
            let words: Vec<u32> = regs
                .iter()
                .flat_map(|&(b, s): &(u64, u64)| [0, b as u32, 0, s as u32])
                .collect();
            Builder::new()
                .begin("")
                .cells("#address-cells", &[2])
                .cells("#size-cells", &[2])
                .begin("memory@40000000")
                .prop("device_type", b"memory\0")
                .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
                .end()
                .begin("intc@8000000")
                .prop("compatible", b"arm,gic-v3\0")
                .cells("#redistributor-regions", &[count])
                .cells("reg", &words)
                .end()
                .end()
                .finish()
        };
        let gic = info(&tree(2)).unwrap().gic.unwrap();
        let windows: Vec<_> = gic.redistributor_windows().collect();
        assert_eq!(
            windows,
            [
                region(0x080A_0000, 0x4_0000),
                region(0x0900_0000, REDISTRIBUTOR_WINDOW)
            ]
        );
        assert_eq!(gic.blocks().count(), 3);
        // Without the property, one region; the rest of `reg` is a GICv2
        // interface a GICv3 may name.
        assert_eq!(info(&tree(1)).unwrap().gic.unwrap().blocks().count(), 2);
        for wrong in [0, 3] {
            assert_eq!(info(&tree(wrong)).err(), Some(BootInfoError::BadReg));
        }
    }

    #[test]
    fn redistributor_regions_the_kernel_cannot_map_are_refused() {
        let tree = |second: (u64, u64)| {
            let words: Vec<u32> = [(0x0800_0000, 0x1_0000), (0x080A_0000, 0x4_0000), second]
                .iter()
                .flat_map(|&(b, s): &(u64, u64)| {
                    [(b >> 32) as u32, b as u32, (s >> 32) as u32, s as u32]
                })
                .collect();
            Builder::new()
                .begin("")
                .cells("#address-cells", &[2])
                .cells("#size-cells", &[2])
                .begin("memory@40000000")
                .prop("device_type", b"memory\0")
                .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
                .end()
                .begin("intc@8000000")
                .prop("compatible", b"arm,gic-v3\0")
                .cells("#redistributor-regions", &[2])
                .cells("reg", &words)
                .end()
                .end()
                .finish()
        };
        assert!(info(&tree((0x0900_0000, 0x4_0000))).is_ok());
        for wrong in [
            (0x0900_0000, 0),
            (0x0900_1000, 0x4_0000),
            ((1 << 48) - 0x2_0000, 0x4_0000),
            (u64::MAX - 0xffff, 0x4_0000),
            (0x080C_0000, 0x4_0000),
            (0x0800_0000, 0x1_0000),
        ] {
            assert_eq!(info(&tree(wrong)).err(), Some(BootInfoError::BadReg));
        }
    }

    #[test]
    fn apple_virtualization_tree_has_ram_gic_and_initrd() {
        let i = info(APPLE_VZ).unwrap();
        assert_eq!(i.memory.as_slice(), [region(0x7000_0000, 0x2000_0000)]);
        assert_eq!(i.uart_pl011, None);
        assert_eq!(i.psci, PsciConduit::Hvc);
        assert_eq!(i.gic.unwrap().version, GicVersion::V3);
        assert_eq!(
            i.gic.unwrap().mapped(),
            [region(0x1000_0000, 0x10000), region(0x1001_0000, 0x20000)]
        );
        assert_eq!(i.initrd, Some(region(0x724f_0000, 0x285_483a)));
    }

    /// A tree with 64 MiB of RAM and a GIC node of `compatible` with
    /// `regs` (address and size cells of two words), which holds `child`,
    /// a node of that `compatible` with one region, if any.
    fn tree_with_gic(
        compatible: &str,
        regs: &[(u64, u64)],
        child: Option<(&str, (u64, u64))>,
    ) -> Vec<u8> {
        let words =
            |(base, size): (u64, u64)| [base, size].map(|w| [(w >> 32) as u32, w as u32]).concat();
        let string = |s: &str| [s.as_bytes(), b"\0"].concat();
        let mut b = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &words((0x4000_0000, 0x400_0000)))
            .end()
            .begin("intc@8000000")
            .prop("compatible", &string(compatible))
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .cells(
                "reg",
                &regs.iter().flat_map(|&r| words(r)).collect::<Vec<_>>(),
            );
        if let Some((compatible, reg)) = child {
            b = b
                .begin("frame")
                .prop("compatible", &string(compatible))
                .cells("reg", &words(reg))
                .end();
        }
        b.end().end().finish()
    }

    #[test]
    fn gic_children_are_not_taken() {
        let its = info(VIRT_GICV3).unwrap().gic.unwrap();
        assert_eq!(its.regs.as_slice().len(), 2);
        assert!(its.regs.as_slice().iter().all(|r| r.base != 0x0808_0000));
        let gic = [(0x0800_0000, 0x1_0000), (0x0801_0000, 0x1_0000)];
        let v2m = Some(("arm,gic-v2m-frame", (0x0802_0000, 0x1000)));
        let tree = tree_with_gic("arm,cortex-a15-gic", &gic, v2m);
        let v2m = info(&tree).unwrap().gic.unwrap();
        assert_eq!(v2m.regs.as_slice(), gic.map(|(b, s)| region(b, s)));
    }

    #[test]
    fn its_node_and_msi_map_of_qemu() {
        let i = info(VIRT_ITS).unwrap();
        let its = i.its.unwrap();
        assert_eq!(its.regs, region(0x0808_0000, 0x2_0000));
        assert_eq!(its.phandle, Some(0x8006));
        assert_eq!(i.msi_map().count(), 1);
        // The map of QEMU is the identity over 16 bits of requester ID.
        assert_eq!(i.device_id(0x0018), Some(0x18));
        assert_eq!(i.device_id(0xFFFF), Some(0xFFFF));
        assert_eq!(i.max_device_id(), Some(0xFFFF));
        // Another PCI segment has no entry.
        assert_eq!(i.device_id(0x1_0018), None);
    }

    #[test]
    fn a_tree_without_an_its_or_a_map_gives_none() {
        for blob in [VIRT, VIRT_GICV3, APPLE_VZ, A64] {
            let i = info(blob).unwrap();
            assert_eq!(i.msi_map().count(), 0, "{:?}", i.its);
            assert_eq!(i.device_id(0x18), None);
            assert_eq!(i.max_device_id(), None);
        }
        assert!(info(VIRT_GICV3).unwrap().its.is_some());
        assert!(info(APPLE_VZ).unwrap().its.is_none());
    }

    #[test]
    fn an_msi_map_entry_translates_inside_its_range() {
        let e = MsiMapEntry {
            segment: 0,
            rid_base: 0x100,
            phandle: 1,
            msi_base: 0x8000,
            length: 0x10,
        };
        assert_eq!(e.device_id(0, 0x100), Some(0x8000));
        assert_eq!(e.device_id(0, 0x10F), Some(0x800F));
        assert_eq!(e.device_id(0, 0x110), None);
        assert_eq!(e.device_id(0, 0xFF), None);
        assert_eq!(e.device_id(1, 0x100), None);
    }

    #[test]
    fn gic_with_too_many_regs_is_an_error() {
        let regs: Vec<_> = (0..GIC_REGIONS as u64 + 1)
            .map(|i| (0x0800_0000 + i * 0x1_0000, 0x1_0000))
            .collect();
        let most = tree_with_gic("arm,gic-v3", &regs[..GIC_REGIONS], None);
        assert_eq!(
            info(&most).unwrap().gic.unwrap().regs.as_slice().len(),
            GIC_REGIONS
        );
        let more = tree_with_gic("arm,gic-v3", &regs, None);
        assert_eq!(info(&more).err(), Some(BootInfoError::TooManyRegions));
    }

    #[test]
    fn gic_with_one_reg_is_an_error() {
        let one = tree_with_gic("arm,gic-400", &[(0x0800_0000, 0x1000)], None);
        assert_eq!(info(&one).err(), Some(BootInfoError::BadReg));
    }

    #[test]
    fn root_without_cells_uses_defaults() {
        assert_eq!(
            info(NOCELLS).unwrap().memory.as_slice(),
            [region(0x4000_0000, 0x1000_0000)]
        );
    }

    #[test]
    fn missing_memory_is_an_error() {
        assert_eq!(info(NOMEM).err(), Some(BootInfoError::NoMemory));
    }

    #[test]
    fn initrd_ending_before_it_starts_is_an_error() {
        assert_eq!(info(BADINITRD).err(), Some(BootInfoError::BadInitrd));
    }

    /// A tree with 64 MiB of RAM whose `chosen` node has `prop`, one of
    /// the two properties of the initrd, and not the other.
    fn tree_with_half_an_initrd(prop: &str) -> Vec<u8> {
        Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
            .end()
            .begin("chosen")
            .cells(prop, &[0, 0x4200_0000])
            .end()
            .end()
            .finish()
    }

    #[test]
    fn initrd_with_only_a_start_is_ignored() {
        let i = info(&tree_with_half_an_initrd("linux,initrd-start")).unwrap();
        assert_eq!(i.initrd, None);
        assert_eq!(i.memory.as_slice(), [region(0x4000_0000, 0x400_0000)]);
    }

    #[test]
    fn initrd_with_only_an_end_is_ignored() {
        let i = info(&tree_with_half_an_initrd("linux,initrd-end")).unwrap();
        assert_eq!(i.initrd, None);
        assert_eq!(i.memory.as_slice(), [region(0x4000_0000, 0x400_0000)]);
    }

    /// A tree with 64 MiB of RAM whose `chosen` node has `rng-seed` with
    /// `value`.
    fn tree_with_seed(value: &[u8]) -> Vec<u8> {
        Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
            .end()
            .begin("chosen")
            .prop("rng-seed", value)
            .end()
            .end()
            .finish()
    }

    #[test]
    fn rng_seed_is_a_range_of_the_blob() {
        let value: Vec<u8> = (1..=32).collect();
        let tree = tree_with_seed(&value);
        let seed = info(&tree).unwrap().seed.unwrap();
        assert_eq!(seed.size, 32);
        let at = seed.base as usize;
        assert_eq!(&tree[at..at + 32], &value[..]);
    }

    #[test]
    fn rng_seed_longer_than_the_kernel_keeps_is_whole_in_the_range() {
        let value = [7u8; SEED_MAX + 10];
        let seed = info(&tree_with_seed(&value)).unwrap().seed.unwrap();
        assert_eq!(seed.size, (SEED_MAX + 10) as u64);
    }

    #[test]
    fn empty_or_missing_rng_seed_is_none() {
        assert_eq!(info(&tree_with_seed(&[])).unwrap().seed, None);
        assert_eq!(info(VIRT).unwrap().seed, None);
        assert_eq!(info(APPLE_VZ).unwrap().seed, None);
    }

    /// A tree with 64 MiB of RAM whose `chosen` node has the properties `props`.
    fn tree_with_chosen(props: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
            .end()
            .begin("chosen");
        for (name, value) in props {
            b = b.prop(name, value);
        }
        b.end().end().finish()
    }

    #[test]
    fn the_identity_seed_is_a_range_of_the_blob_of_exactly_32_bytes() {
        let value: Vec<u8> = (0..32).map(|i| i as u8 + 1).collect();
        let tree = tree_with_chosen(&[("stafeto,identity-seed", &value)]);
        let i = info(&tree).unwrap();
        assert!(!i.identity_bad);
        let [found] = i.identity_copies.as_slice() else {
            panic!("one copy");
        };
        assert_eq!(found.size, 32);
        let at = found.base as usize;
        assert_eq!(&tree[at..at + 32], &value[..]);
        // The rng-seed is not an identity, and a tree with neither says nothing.
        let tree = tree_with_chosen(&[("rng-seed", &value)]);
        let i = info(&tree).unwrap();
        assert!(i.identity_copies.as_slice().is_empty() && !i.identity_bad);
        let i = info(VIRT).unwrap();
        assert!(i.identity_copies.as_slice().is_empty() && !i.identity_bad);
    }

    /// A seed of another length, a doubled seed, a short or doubled failure code: the tree is
    /// malformed, and every copy of a seed is still recorded, so that the kernel clears it.
    #[test]
    fn a_malformed_identity_is_flagged_and_every_copy_is_recorded() {
        let v32 = [9u8; 32];
        let bad = |props: &[(&str, &[u8])]| {
            let tree = tree_with_chosen(props);
            let i = info(&tree).unwrap();
            (
                i.identity_bad,
                i.identity_copies.as_slice().len(),
                i.identity_failed,
            )
        };
        // Wrong lengths.
        assert_eq!(
            bad(&[("stafeto,identity-seed", &v32[..31])]),
            (true, 1, None)
        );
        assert_eq!(
            bad(&[("stafeto,identity-seed", &[v32.to_vec(), vec![1]].concat())]),
            (true, 1, None)
        );
        assert_eq!(bad(&[("stafeto,identity-seed", &[])]), (true, 1, None));
        // A doubled seed (the builder keeps both properties).
        assert_eq!(
            bad(&[
                ("stafeto,identity-seed", &v32),
                ("stafeto,identity-seed", &v32)
            ]),
            (true, 2, None)
        );
        // More than the parser records: still bad, the first four recorded.
        let many: Vec<(&str, &[u8])> = (0..6)
            .map(|_| ("stafeto,identity-seed", &v32[..]))
            .collect();
        assert_eq!(bad(&many), (true, 4, None));
        // A failure code of 3 or 5 bytes, and a doubled one.
        assert_eq!(
            bad(&[("stafeto,identity-failed", &[0, 0, 2])]),
            (true, 0, None)
        );
        assert_eq!(
            bad(&[("stafeto,identity-failed", &[0, 0, 0, 0, 2])]),
            (true, 0, Some(0))
        );
        assert_eq!(
            bad(&[
                ("stafeto,identity-failed", &[0, 0, 0, 2]),
                ("stafeto,identity-failed", &[0, 0, 0, 3])
            ]),
            (true, 0, Some(3))
        );
        // A good seed with a good failure code: not malformed here (the kernel reads the code).
        assert_eq!(
            bad(&[
                ("stafeto,identity-seed", &v32),
                ("stafeto,identity-failed", &[0, 0, 0, 2])
            ]),
            (false, 1, Some(2))
        );
    }

    #[test]
    fn the_identity_failure_code_is_read_from_chosen_only() {
        let tree = tree_with_chosen(&[("stafeto,identity-failed", &[0, 0, 0, 2])]);
        let i = info(&tree).unwrap();
        assert_eq!((i.identity_failed, i.identity_bad), (Some(2), false));
        assert_eq!(info(VIRT).unwrap().identity_failed, None);
        let tree = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
            .prop("stafeto,identity-seed", &[1; 32])
            .prop("stafeto,identity-failed", &[0, 0, 0, 1])
            .end()
            .end()
            .finish();
        let i = info(&tree).unwrap();
        assert!(i.identity_copies.as_slice().is_empty());
        assert_eq!((i.identity_failed, i.identity_bad), (None, false));
    }

    #[test]
    fn rng_seed_outside_chosen_is_ignored() {
        let tree = Builder::new()
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("memory@40000000")
            .prop("device_type", b"memory\0")
            .cells("reg", &[0, 0x4000_0000, 0, 0x400_0000])
            .prop("rng-seed", &[1; 32])
            .end()
            .end()
            .finish();
        assert_eq!(info(&tree).unwrap().seed, None);
    }

    #[test]
    fn region_list_refuses_overflow() {
        let mut list = RegionList::<1>::new();
        assert!(list.push(region(1, 1)).is_ok());
        assert_eq!(list.push(region(2, 2)), Err(BootInfoError::TooManyRegions));
    }

    #[test]
    fn reserved_memory_children_are_reserved_and_no_map_is_noted() {
        let i = info(A64).unwrap();
        assert_eq!(
            i.reserved.as_slice(),
            [
                region(0x4000_0000, 0x8_0000),
                region(0x7e00_0000, 0x100_0000)
            ]
        );
        assert_eq!(i.no_map.as_slice(), [region(0x4000_0000, 0x8_0000)]);
    }

    #[test]
    fn disabled_reserved_memory_children_are_not_reserved() {
        let i = info(A64).unwrap();
        let disabled = region(0x7f00_0000, 0x10_0000);
        assert!(!i.reserved.as_slice().contains(&disabled));
        assert!(!i.no_map.as_slice().contains(&disabled));
    }

    #[test]
    fn virt_has_no_no_map_regions() {
        assert!(info(VIRT).unwrap().no_map.as_slice().is_empty());
    }

    #[test]
    fn never_panics_on_any_single_corrupted_byte() {
        for blob in [VIRT, VIRT_GICV3, A64] {
            for i in 0..blob.len() {
                let mut b = blob.to_vec();
                b[i] ^= 0x5a;
                if let Ok(fdt) = Fdt::new(&b) {
                    let _ = parse(&fdt);
                }
            }
        }
    }
}
