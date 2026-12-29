// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The frame buffer the firmware describes in `/chosen/framebuffer*` of the device tree
//! (stafeto-design tasks/2026-12-27-pi5-hdmi-design.md, sections 4 and 6.1). The tree comes
//! from the firmware and the reader takes any bytes: what does not pass every check gives a
//! `Refusal`, and no window is made. The kernel checks the range against memory once more.
//!
//! `report` prints the facts of the tree the probe needs and nothing else: the tree holds the
//! command line with the key of SSH, the serial number and the addresses of the network.

use core::fmt::Write;
use core::ops::Range;

use kboot::fdt::{Event, Fdt};
use textscreen::handoff::{Handoff, Refusal};
use textscreen::{Format, Layout};

const PAGE: u64 = 4096;
/// The nodes of the two kinds a walk keeps.
const NODES: usize = 4;
const BANKS: usize = 16;
/// The children of `/reserved-memory` with a `reg` a walk keeps.
const RESERVED: usize = 16;
/// The firmware of the board puts its buffer below 1 GiB, and the peripherals start at
/// 0x10_0000_0000: a range that ends above 4 GiB is no buffer.
const LIMIT: u64 = 1 << 32;
/// The bytes of a string of the tree a line prints.
const SHOWN: usize = 48;

/// The values of one `/chosen/framebuffer*` node.
#[derive(Clone, Copy, Default)]
struct Node<'a> {
    name: &'a str,
    reg: Option<&'a [u8]>,
    width: Option<&'a [u8]>,
    height: Option<&'a [u8]>,
    stride: Option<&'a [u8]>,
    format: Option<&'a [u8]>,
    status: Option<&'a [u8]>,
}

/// What the walk takes from the tree.
#[derive(Default)]
struct Facts<'a> {
    nodes: [Node<'a>; NODES],
    count: usize,
    root_cells: (Option<u32>, Option<u32>),
    chosen_cells: (Option<u32>, Option<u32>),
    /// The `reg` of each `/memory` node.
    memory: [&'a [u8]; BANKS],
    banks: usize,
    /// There were more `/memory` nodes than fit: nothing lies clear of memory.
    more_banks: bool,
    /// The name and `reg` of each child of `/reserved-memory` that has one.
    reserved: [(&'a str, &'a [u8]); RESERVED],
    reserved_count: usize,
    /// There were more of them than fit: nothing lies clear of them.
    more_reserved: bool,
    reserved_cells: (Option<u32>, Option<u32>),
    fb_status: Option<&'a [u8]>,
    fb_compatible: Option<&'a [u8]>,
    fb_node: bool,
    alias_display0: bool,
    alias_fb: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Other,
    Chosen,
    Framebuffer,
    Memory,
    Aliases,
    Soc,
    Fb,
    Reserved,
    ReservedChild,
}

fn cell(value: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(value.try_into().ok()?))
}

fn walk<'a>(fdt: &Fdt<'a>) -> Option<Facts<'a>> {
    let mut facts = Facts::default();
    // What each open node is, the root at 1.
    let mut places = [Place::Other; kboot::fdt::MAX_DEPTH + 1];
    let mut depth = 0;
    let mut open = "";
    fdt.walk(|event| match event {
        Event::BeginNode { name, depth: at } => {
            depth = at;
            let place = match (at, places[at - 1]) {
                (2, _) if name == "chosen" => Place::Chosen,
                (2, _) if name == "aliases" => Place::Aliases,
                (2, _) if name == "memory" || name.starts_with("memory@") => Place::Memory,
                (2, _) if name == "soc" || name.starts_with("soc@") => Place::Soc,
                (3, Place::Chosen) if name.starts_with("framebuffer") => Place::Framebuffer,
                (3, Place::Soc) if name == "fb" || name.starts_with("fb@") => Place::Fb,
                (2, _) if name == "reserved-memory" => Place::Reserved,
                (3, Place::Reserved) => {
                    open = name;
                    Place::ReservedChild
                }
                _ => Place::Other,
            };
            places[at] = place;
            if place == Place::Framebuffer {
                if facts.count < NODES {
                    facts.nodes[facts.count].name = name;
                }
                facts.count += 1;
            }
            facts.fb_node |= place == Place::Fb;
        }
        Event::EndNode => depth -= 1,
        Event::Prop { name, value } => match places[depth] {
            _ if depth == 1 && name == "#address-cells" => facts.root_cells.0 = cell(value),
            _ if depth == 1 && name == "#size-cells" => facts.root_cells.1 = cell(value),
            Place::Chosen if name == "#address-cells" => facts.chosen_cells.0 = cell(value),
            Place::Chosen if name == "#size-cells" => facts.chosen_cells.1 = cell(value),
            Place::Framebuffer if facts.count <= NODES => {
                let node = &mut facts.nodes[facts.count - 1];
                let slot = match name {
                    "reg" => &mut node.reg,
                    "width" => &mut node.width,
                    "height" => &mut node.height,
                    "stride" => &mut node.stride,
                    "format" => &mut node.format,
                    "status" => &mut node.status,
                    _ => return,
                };
                *slot = slot.or(Some(value));
            }
            Place::Memory if name == "reg" => {
                if facts.banks < BANKS {
                    facts.memory[facts.banks] = value;
                    facts.banks += 1;
                } else {
                    facts.more_banks = true;
                }
            }
            Place::Reserved if name == "#address-cells" => facts.reserved_cells.0 = cell(value),
            Place::Reserved if name == "#size-cells" => facts.reserved_cells.1 = cell(value),
            Place::ReservedChild if name == "reg" => {
                if facts.reserved_count < RESERVED {
                    facts.reserved[facts.reserved_count] = (open, value);
                    facts.reserved_count += 1;
                } else {
                    facts.more_reserved = true;
                }
            }
            Place::Aliases => {
                facts.alias_display0 |= name == "display0";
                facts.alias_fb |= name == "fb";
            }
            Place::Fb if name == "status" => facts.fb_status = Some(value),
            Place::Fb if name == "compatible" => facts.fb_compatible = Some(value),
            _ => {}
        },
    })
    .ok()?;
    Some(facts)
}

fn parse(tree: &[u8]) -> Option<(Fdt<'_>, Facts<'_>)> {
    let fdt = Fdt::new(tree).ok()?;
    let facts = walk(&fdt)?;
    Some((fdt, facts))
}

/// The ranges of a `reg` of `address` and `size` cells; None for a value of another shape or
/// cells that are neither 1 nor 2.
fn ranges(reg: &[u8], (address, size): (u32, u32)) -> Option<impl Iterator<Item = (u64, u64)>> {
    if !(1..=2).contains(&address) || !(1..=2).contains(&size) {
        return None;
    }
    let (a, s) = (address as usize * 4, size as usize * 4);
    if reg.is_empty() || !reg.len().is_multiple_of(a + s) {
        return None;
    }
    let number = |bytes: &[u8]| bytes.iter().fold(0u64, |n, &b| n << 8 | u64::from(b));
    Some(
        reg.chunks_exact(a + s)
            .map(move |entry| (number(&entry[..a]), number(&entry[a..]))),
    )
}

impl Facts<'_> {
    /// The cells of a `reg` under the root (the defaults of the format: 2 and 1).
    fn root_cells(&self) -> (u32, u32) {
        (
            self.root_cells.0.unwrap_or(2),
            self.root_cells.1.unwrap_or(1),
        )
    }

    /// The cells of a `reg` under `/reserved-memory`: its own, or the root's.
    fn reserved_cells(&self) -> (u32, u32) {
        let root = self.root_cells();
        (
            self.reserved_cells.0.unwrap_or(root.0),
            self.reserved_cells.1.unwrap_or(root.1),
        )
    }

    /// The cells of a `reg` under `/chosen`: its own, or the root's.
    fn chosen_cells(&self) -> (u32, u32) {
        let root = self.root_cells();
        (
            self.chosen_cells.0.unwrap_or(root.0),
            self.chosen_cells.1.unwrap_or(root.1),
        )
    }
}

/// Whether the two ranges share a byte.
fn meet(a: &Range<u64>, base: u64, len: u64) -> bool {
    len > 0 && a.start < base.saturating_add(len) && base < a.end
}

/// Whether `range` meets the whole pages of `len` bytes at `base`.
fn meet_pages(range: &Range<u64>, base: u64, len: u64) -> bool {
    meet(
        range,
        base & !(PAGE - 1),
        if len == 0 {
            0
        } else {
            len.saturating_add(base % PAGE).next_multiple_of(PAGE)
        },
    )
}

/// Refuses a range that meets what the firmware keeps for itself, outside `/memory` or in it.
fn reserved(range: &Range<u64>, fdt: &Fdt, facts: &Facts) -> Result<(), Refusal> {
    if cfg!(feature = "break-fb-reserved") {
        return Ok(());
    }
    if facts.more_reserved
        || fdt
            .reservations()
            .any(|(base, len)| meet_pages(range, base, len))
    {
        return Err(Refusal::Reserved);
    }
    for (_, reg) in &facts.reserved[..facts.reserved_count] {
        let mut kept = ranges(reg, facts.reserved_cells()).ok_or(Refusal::Reserved)?;
        if kept.any(|(base, len)| meet_pages(range, base, len)) {
            return Err(Refusal::Reserved);
        }
    }
    Ok(())
}

/// One node through every check of the design (6.1).
fn check(
    node: &Node,
    fdt: &Fdt,
    facts: &Facts,
    mut devices: impl Iterator<Item = (u64, u64)>,
) -> Result<(u64, Layout), Refusal> {
    if let Some(status) = node.status
        && status != b"okay\0"
    {
        return Err(Refusal::Disabled);
    }
    let number = |value: Option<&[u8]>| value.and_then(cell).ok_or(Refusal::Property);
    let format = node
        .format
        .and_then(|f| f.strip_suffix(b"\0"))
        .ok_or(Refusal::Property)?;
    let format = Format::from_name(format).ok_or(Refusal::Format)?;
    let (width, height) = (number(node.width)?, number(node.height)?);
    let mut stride = number(node.stride)?;
    if cfg!(feature = "break-fb-stride") {
        stride = width.saturating_mul(format.bytes());
    }
    let layout = Layout::new(width, height, stride, format).ok_or(Refusal::Shape)?;
    let (base, size) = node
        .reg
        .and_then(|reg| ranges(reg, facts.chosen_cells())?.next())
        .ok_or(Refusal::Size)?;
    let picture = layout.size() as u64;
    if picture > size {
        return Err(Refusal::Size);
    }
    // The rest of the last page is mapped with the picture, whatever `size` says of it: the service
    // writes the picture alone.
    let len = picture.next_multiple_of(PAGE);
    let end = base.checked_add(len).ok_or(Refusal::Address)?;
    if !base.is_multiple_of(PAGE) || end > LIMIT {
        return Err(Refusal::Address);
    }
    let range = base..end;
    if !cfg!(feature = "break-fb-in-ram") {
        if facts.more_banks || facts.banks == 0 {
            return Err(Refusal::InMemory);
        }
        for reg in &facts.memory[..facts.banks] {
            let mut banks = ranges(reg, facts.root_cells()).ok_or(Refusal::InMemory)?;
            // Whole pages of memory, as the kernel takes them.
            if banks
                .any(|(at, size)| meet(&range, at & !(PAGE - 1), size.saturating_add(at % PAGE)))
            {
                return Err(Refusal::InMemory);
            }
        }
    }
    reserved(&range, fdt, facts)?;
    if devices.any(|(at, len)| meet(&range, at, len)) {
        return Err(Refusal::InDevice);
    }
    Ok((base, layout))
}

/// The bytes of the window over a buffer: its picture in whole pages.
pub fn window_len(layout: &Layout) -> u64 {
    (layout.size() as u64).next_multiple_of(PAGE)
}

/// The first `/chosen/framebuffer*` node of the tree in `tree` that passes every check, or why
/// the first node does not (`Absent` without any). `devices` are the physical ranges (start,
/// length) of the other windows of init's table.
pub fn find<D>(tree: &[u8], devices: D) -> Handoff
where
    D: Iterator<Item = (u64, u64)> + Clone,
{
    let Some((fdt, facts)) = parse(tree) else {
        return Handoff::None(Refusal::Tree);
    };
    let mut why = None;
    for node in &facts.nodes[..facts.count.min(NODES)] {
        match check(node, &fdt, &facts, devices.clone()) {
            Ok((base, layout)) => return Handoff::Buffer { base, layout },
            Err(refusal) => why = why.or(Some(refusal)),
        }
    }
    Handoff::None(why.unwrap_or(Refusal::Absent))
}

/// A string of the tree as a line prints it: its printable ASCII, `SHOWN` bytes at most; the
/// zeros between the strings of a list are commas.
struct Text<'a>(Option<&'a [u8]>);

impl core::fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some(bytes) = self.0 else {
            return f.write_str("-");
        };
        let bytes = bytes.strip_suffix(b"\0").unwrap_or(bytes);
        for &b in bytes.iter().take(SHOWN) {
            f.write_char(match b {
                0 => ',',
                0x20..=0x7e => char::from(b),
                _ => '?',
            })?;
        }
        Ok(())
    }
}

/// A cell of a node as a line prints it.
struct Cell<'a>(Option<&'a [u8]>);

impl core::fmt::Display for Cell<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0.and_then(cell) {
            Some(n) => write!(f, "{n}"),
            None => f.write_str("-"),
        }
    }
}

/// The lines of the report (design 4.1): the framebuffer nodes, the node `fb` of the SoC, the
/// two aliases, the memory, its reservations and the children of `/reserved-memory`. Each call of `line` is one line.
pub fn report(tree: &[u8], line: &mut dyn FnMut(core::fmt::Arguments)) {
    let Some((fdt, facts)) = parse(tree) else {
        return line(format_args!("fb-probe: tree: does not parse"));
    };
    line(format_args!("fb-probe: framebuffer nodes: {}", facts.count));
    for node in &facts.nodes[..facts.count.min(NODES)] {
        line(format_args!(
            "fb-probe: node {}: width {} height {} stride {} format {} status {}",
            Text(Some(node.name.as_bytes())),
            Cell(node.width),
            Cell(node.height),
            Cell(node.stride),
            Text(node.format),
            Text(node.status),
        ));
        let reg = node.reg.and_then(|reg| ranges(reg, facts.chosen_cells()));
        match reg {
            Some(ranges) => {
                for (base, size) in ranges.take(2) {
                    line(format_args!("fb-probe:   reg {base:#x} size {size:#x}"));
                }
            }
            None => line(format_args!("fb-probe:   reg -")),
        }
    }
    line(format_args!(
        "fb-probe: soc fb: {}, status {} compatible {}",
        if facts.fb_node { "present" } else { "absent" },
        Text(facts.fb_status),
        Text(facts.fb_compatible),
    ));
    let held = |is: bool| if is { "yes" } else { "no" };
    line(format_args!(
        "fb-probe: aliases: display0 {} fb {}",
        held(facts.alias_display0),
        held(facts.alias_fb),
    ));
    for reg in &facts.memory[..facts.banks] {
        for (base, size) in ranges(reg, facts.root_cells()).into_iter().flatten() {
            line(format_args!("fb-probe: memory {base:#x} size {size:#x}"));
        }
    }
    for reservation in fdt.reservations().take(BANKS) {
        line(format_args!(
            "fb-probe: memreserve {:#x} size {:#x}",
            reservation.0, reservation.1
        ));
    }
    for &(name, reg) in &facts.reserved[..facts.reserved_count] {
        let name = Text(Some(name.as_bytes()));
        match ranges(reg, facts.reserved_cells()) {
            Some(ranges) => {
                for (base, size) in ranges.take(2) {
                    line(format_args!(
                        "fb-probe: reserved {name} {base:#x} size {size:#x}"
                    ));
                }
            }
            None => line(format_args!("fb-probe: reserved {name} -")),
        }
    }
}

#[cfg(test)]
mod tests;
