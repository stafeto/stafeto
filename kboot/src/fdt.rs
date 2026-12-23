// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Minimal flattened device tree (FDT) reader: header, memory reservation
//! block and a structure-block walker. It never allocates, and every read is
//! bounds checked, so a malformed blob yields an error and never a fault.

use core::ops::Range;

const MAGIC: u32 = 0xd00d_feed;
/// Size of the FDT header; enough to learn the size of the whole blob.
pub const HEADER_SIZE: usize = 40;
const TOKEN_BEGIN_NODE: u32 = 1;
const TOKEN_END_NODE: u32 = 2;
const TOKEN_PROP: u32 = 3;
const TOKEN_NOP: u32 = 4;
const TOKEN_END: u32 = 9;

/// Deepest node nesting the walker accepts.
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdtError {
    BadMagic,
    Truncated,
    UnsupportedVersion(u32),
    BadToken(u32),
    BadString,
    TooDeep,
}

/// One step of a depth-first walk over the structure block. The root node has
/// depth 1 and an empty name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    BeginNode { name: &'a str, depth: usize },
    Prop { name: &'a str, value: &'a [u8] },
    EndNode,
}

pub struct Fdt<'a> {
    data: &'a [u8],
    off_struct: usize,
    size_struct: usize,
    off_strings: usize,
    size_strings: usize,
    off_rsvmap: usize,
}

pub(crate) fn be32(data: &[u8], off: usize) -> Result<u32, FdtError> {
    let end = off.checked_add(4).ok_or(FdtError::Truncated)?;
    let b = data.get(off..end).ok_or(FdtError::Truncated)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn be64(data: &[u8], off: usize) -> Result<u64, FdtError> {
    let hi = u64::from(be32(data, off)?);
    let lo = u64::from(be32(data, off.checked_add(4).ok_or(FdtError::Truncated)?)?);
    Ok((hi << 32) | lo)
}

/// The NUL-terminated UTF-8 string at the start of `bytes`.
fn cstr(bytes: &[u8]) -> Result<&str, FdtError> {
    let len = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or(FdtError::Truncated)?;
    core::str::from_utf8(&bytes[..len]).map_err(|_| FdtError::BadString)
}

fn align4(x: usize) -> usize {
    (x + 3) & !3
}

/// Size of the whole blob, read from its header alone.
pub fn total_size_from_header(header: &[u8]) -> Result<usize, FdtError> {
    if be32(header, 0)? != MAGIC {
        return Err(FdtError::BadMagic);
    }
    let total = be32(header, 4)? as usize;
    if total < HEADER_SIZE {
        return Err(FdtError::Truncated);
    }
    Ok(total)
}

impl<'a> Fdt<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, FdtError> {
        let total = total_size_from_header(data)?;
        if total > data.len() {
            return Err(FdtError::Truncated);
        }
        let data = &data[..total];
        let off_struct = be32(data, 8)? as usize;
        let off_strings = be32(data, 12)? as usize;
        let off_rsvmap = be32(data, 16)? as usize;
        let version = be32(data, 20)?;
        if version < 17 {
            return Err(FdtError::UnsupportedVersion(version));
        }
        let size_strings = be32(data, 32)? as usize;
        let size_struct = be32(data, 36)? as usize;
        let within =
            |off: usize, size: usize| off.checked_add(size).is_some_and(|end| end <= total);
        if !within(off_struct, size_struct)
            || !within(off_strings, size_strings)
            || off_rsvmap >= total
        {
            return Err(FdtError::Truncated);
        }
        Ok(Self {
            data,
            off_struct,
            size_struct,
            off_strings,
            size_strings,
            off_rsvmap,
        })
    }

    /// Entries of the memory reservation block, up to the terminating zero pair.
    pub fn reservations(&self) -> Reservations<'a> {
        Reservations {
            data: self.data,
            off: self.off_rsvmap,
        }
    }

    /// The length of the blob up to the end of its last block (header, memory reservations,
    /// structure, strings), at most `totalsize`. The tail past it is free space that a writer
    /// of the tree may have left with old values; gaps between the blocks count as part of the
    /// length.
    pub fn used_size(&self) -> usize {
        // The reservations end with a pair of zeros.
        let reserved = self.off_rsvmap + 16 * (self.reservations().count() + 1);
        HEADER_SIZE
            .max(reserved)
            .max(self.off_struct + self.size_struct)
            .max(self.off_strings + self.size_strings)
            .min(self.data.len())
    }

    /// The range in the blob of the next property value, at or after `from` in the blob, whose
    /// name is one of `names`; `from` is 0 or the end of a range this gave out.
    fn value_from(&self, from: usize, names: &[&str]) -> Option<Range<usize>> {
        let end = self.off_struct + self.size_struct;
        let strings = &self.data[self.off_strings..self.off_strings + self.size_strings];
        let mut off = align4(from.max(self.off_struct));
        while off + 4 <= end {
            let token = be32(self.data, off).ok()?;
            off += 4;
            match token {
                TOKEN_BEGIN_NODE => off = align4(off + cstr(&self.data[off..end]).ok()?.len() + 1),
                TOKEN_END_NODE | TOKEN_NOP => {}
                TOKEN_PROP => {
                    let len = be32(self.data, off).ok()? as usize;
                    let name = be32(self.data, off + 4).ok()? as usize;
                    let value = off + 8..(off + 8).checked_add(len).filter(|&e| e <= end)?;
                    let name = cstr(strings.get(name..)?).ok()?;
                    if names.contains(&name) {
                        return Some(value);
                    }
                    off = align4(value.end);
                }
                _ => return None,
            }
        }
        None
    }

    /// The offset in the blob of `value`, a slice `walk` gave out.
    pub(crate) fn offset_of(&self, value: &[u8]) -> usize {
        value.as_ptr() as usize - self.data.as_ptr() as usize
    }

    /// Walks the structure block depth first, calling `f` for every node start,
    /// property and node end.
    pub fn walk(&self, mut f: impl FnMut(Event<'a>)) -> Result<(), FdtError> {
        let data: &'a [u8] = self.data;
        let end = self.off_struct + self.size_struct;
        let strings = &data[self.off_strings..self.off_strings + self.size_strings];
        let mut off = self.off_struct;
        let mut depth = 0usize;
        loop {
            if off + 4 > end {
                return Err(FdtError::Truncated);
            }
            let token = be32(data, off)?;
            off += 4;
            match token {
                TOKEN_BEGIN_NODE => {
                    let name = cstr(&data[off..end])?;
                    off = align4(off + name.len() + 1);
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return Err(FdtError::TooDeep);
                    }
                    f(Event::BeginNode { name, depth });
                }
                TOKEN_END_NODE => {
                    if depth == 0 {
                        return Err(FdtError::BadToken(token));
                    }
                    depth -= 1;
                    f(Event::EndNode);
                }
                TOKEN_PROP => {
                    if off + 8 > end {
                        return Err(FdtError::Truncated);
                    }
                    let len = be32(data, off)? as usize;
                    let nameoff = be32(data, off + 4)? as usize;
                    off += 8;
                    let value_end = off.checked_add(len).ok_or(FdtError::Truncated)?;
                    if value_end > end && !cfg!(feature = "break-fdt-value-bounds") {
                        return Err(FdtError::Truncated);
                    }
                    let name = strings
                        .get(nameoff..)
                        .ok_or(FdtError::BadString)
                        .and_then(cstr)?;
                    f(Event::Prop {
                        name,
                        value: &data[off..value_end],
                    });
                    off = align4(value_end);
                }
                TOKEN_NOP => {}
                TOKEN_END => {
                    return if depth == 0 {
                        Ok(())
                    } else {
                        Err(FdtError::Truncated)
                    };
                }
                other => return Err(FdtError::BadToken(other)),
            }
        }
    }
}

/// Writes zeros over the value of every property of the blob whose name is one of `names`,
/// in every node, however many there are: the number of values written. A blob that `walk`
/// rejects is written up to the place of the fault. One pass over the structure block.
pub fn clear_values(blob: &mut [u8], names: &[&str]) -> Result<usize, FdtError> {
    let (mut from, mut cleared) = (0, 0);
    while let Some(value) = Fdt::new(blob)?.value_from(from, names) {
        from = value.end;
        blob[value].fill(0);
        cleared += 1;
    }
    Ok(cleared)
}

/// The entries of the memory reservation block (`Fdt::reservations`):
/// (address, size) pairs up to the pair of zeros that ends the block, or
/// up to the end of the blob when a pair is cut short.
pub struct Reservations<'a> {
    data: &'a [u8],
    off: usize,
}

impl Iterator for Reservations<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        let addr = be64(self.data, self.off).ok()?;
        let size = be64(self.data, self.off.checked_add(8)?).ok()?;
        if addr == 0 && size == 0 {
            return None;
        }
        self.off += 16;
        Some((addr, size))
    }
}

#[cfg(all(feature = "builder", not(test)))]
use alloc::vec::Vec;

/// Writes blobs, for tests and for the boot loader (feature `builder`, which the
/// kernel leaves off): the tokens of a structure block in the order
/// given, whether they nest or not, after a header of version 17 and an
/// empty memory reservation block.
#[cfg(any(test, feature = "builder"))]
pub struct Builder {
    structure: Vec<u8>,
    strings: Vec<u8>,
}

#[cfg(any(test, feature = "builder"))]
impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "builder"))]
impl Builder {
    pub fn new() -> Self {
        Self {
            structure: Vec::new(),
            strings: Vec::new(),
        }
    }

    fn token(mut self, token: u32) -> Self {
        self.structure.extend(token.to_be_bytes());
        self
    }

    fn pad(&mut self) {
        self.structure.resize(align4(self.structure.len()), 0);
    }

    pub fn begin(mut self, name: &str) -> Self {
        self = self.token(TOKEN_BEGIN_NODE);
        self.structure.extend(name.as_bytes());
        self.structure.push(0);
        self.pad();
        self
    }

    pub fn prop(mut self, name: &str, value: &[u8]) -> Self {
        let nameoff = self.strings.len() as u32;
        self.strings.extend(name.as_bytes());
        self.strings.push(0);
        self = self.token(TOKEN_PROP);
        self.structure.extend((value.len() as u32).to_be_bytes());
        self.structure.extend(nameoff.to_be_bytes());
        self.structure.extend(value);
        self.pad();
        self
    }

    /// A property of big-endian 32-bit cells.
    pub fn cells(self, name: &str, cells: &[u32]) -> Self {
        let value: Vec<u8> = cells.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.prop(name, &value)
    }

    pub fn end(self) -> Self {
        self.token(TOKEN_END_NODE)
    }

    /// The blob, with the END token after the tokens given.
    pub fn finish(self) -> Vec<u8> {
        let Builder { structure, strings } = self.token(TOKEN_END);
        let rsvmap = HEADER_SIZE;
        let off_struct = rsvmap + 16;
        let off_strings = off_struct + structure.len();
        let total = off_strings + strings.len();
        let mut blob = Vec::new();
        for word in [
            MAGIC,
            total as u32,
            off_struct as u32,
            off_strings as u32,
            rsvmap as u32,
            17,
            16,
            0,
            strings.len() as u32,
            structure.len() as u32,
        ] {
            blob.extend(word.to_be_bytes());
        }
        blob.resize(off_struct, 0);
        blob.extend(structure);
        blob.extend(strings);
        blob
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIRT: &[u8] = include_bytes!("../tests/fixtures/virt.dtb");

    fn off_struct(blob: &[u8]) -> usize {
        be32(blob, 8).unwrap() as usize
    }

    /// The free space a writer leaves after the blocks is no part of the used length, and the
    /// blob cut to that length parses to the same tree.
    #[test]
    fn used_size_ends_with_the_last_block() {
        let blob = Builder::new().begin("").prop("a", b"1234").end().finish();
        let used = Fdt::new(&blob).unwrap().used_size();
        assert_eq!(used, blob.len());
        let mut slack = blob.clone();
        slack.resize(blob.len() + 4096, 0xa5);
        slack[4..8].copy_from_slice(&((blob.len() + 4096) as u32).to_be_bytes());
        assert_eq!(Fdt::new(&slack).unwrap().used_size(), used);
        let mut cut = slack[..used].to_vec();
        cut[4..8].copy_from_slice(&(used as u32).to_be_bytes());
        assert!(Fdt::new(&cut).unwrap().walk(|_| {}).is_ok());
        assert!(Fdt::new(VIRT).unwrap().used_size() <= VIRT.len());
    }

    /// Blocks in another order (strings before the structure block): the length is the end of
    /// whichever block ends last.
    #[test]
    fn used_size_takes_the_last_block_of_any_order() {
        let blob = Builder::new().begin("").prop("a", b"1234").end().finish();
        let (off_struct, size_struct) = (off_struct(&blob), be32(&blob, 36).unwrap() as usize);
        let strings = blob[off_struct + size_struct..].to_vec();
        let mut other = blob[..off_struct].to_vec();
        other.extend(&strings);
        other.resize(align4(other.len()), 0);
        let structure_at = other.len();
        other.extend(&blob[off_struct..off_struct + size_struct]);
        let used = other.len();
        other.resize(used + 64, 0xa5);
        let total = other.len() as u32;
        other[4..8].copy_from_slice(&total.to_be_bytes());
        other[8..12].copy_from_slice(&(structure_at as u32).to_be_bytes());
        other[12..16].copy_from_slice(&(off_struct as u32).to_be_bytes());
        let fdt = Fdt::new(&other).unwrap();
        assert!(fdt.walk(|_| {}).is_ok());
        assert_eq!(fdt.used_size(), used);
    }

    /// A reservation map with no pair of zeros: the length stays within the blob.
    #[test]
    fn used_size_stops_at_the_end_of_an_unterminated_reservation_map() {
        let mut blob = Builder::new().begin("").end().finish();
        let at = blob.len() - 8;
        blob[16..20].copy_from_slice(&(at as u32).to_be_bytes());
        blob[at..].fill(1);
        assert_eq!(Fdt::new(&blob).unwrap().used_size(), blob.len());
    }

    /// Every value of the names goes to zero: several in one node, in two nodes of one name,
    /// more than the parser records, an empty one; the other properties stay.
    #[test]
    fn clear_values_writes_zeros_over_every_copy() {
        let mut builder = Builder::new().begin("").begin("chosen");
        for _ in 0..6 {
            builder = builder.prop("stafeto,identity-seed", b"BBBBB");
        }
        builder = builder
            .prop("rng-seed", b"AAAA")
            .prop("kept", b"KKKK")
            .prop("rng-seed", b"")
            .prop("rng-seed", b"AAAAAAA")
            .end()
            .begin("chosen")
            .prop("rng-seed", b"AAAA")
            .begin("deeper")
            .prop("stafeto,identity-seed", b"BBBB")
            .end()
            .end()
            .end();
        let mut blob = builder.finish();
        let length = blob.len();
        assert_eq!(
            clear_values(&mut blob, &crate::bootinfo::SEED_PROPERTIES),
            Ok(11)
        );
        assert_eq!(blob.len(), length);
        let mut kept = 0;
        Fdt::new(&blob)
            .unwrap()
            .walk(|e| {
                if let Event::Prop { name, value } = e {
                    if name == "kept" {
                        assert_eq!(value, b"KKKK");
                        kept += 1;
                    } else {
                        assert!(value.iter().all(|&b| b == 0), "{name}: {value:?}");
                    }
                }
            })
            .unwrap();
        assert_eq!(kept, 1);
    }

    #[test]
    fn parses_header_of_valid_blob() {
        assert!(Fdt::new(VIRT).is_ok());
    }

    #[test]
    fn walk_sees_top_level_nodes() {
        let fdt = Fdt::new(VIRT).unwrap();
        let mut names = Vec::new();
        fdt.walk(|e| {
            if let Event::BeginNode { name, depth: 2 } = e {
                names.push(name);
            }
        })
        .unwrap();
        assert_eq!(
            names,
            [
                "psci",
                "memory@40000000",
                "pl011@9000000",
                "pl011@9040000",
                "intc@8000000",
                "chosen"
            ]
        );
    }

    #[test]
    fn walk_balances_begin_and_end() {
        let fdt = Fdt::new(VIRT).unwrap();
        let (mut begins, mut ends) = (0, 0);
        fdt.walk(|e| match e {
            Event::BeginNode { .. } => begins += 1,
            Event::EndNode => ends += 1,
            Event::Prop { .. } => {}
        })
        .unwrap();
        assert_eq!(begins, 7);
        assert_eq!(begins, ends);
    }

    #[test]
    fn walk_reports_property_values() {
        let fdt = Fdt::new(VIRT).unwrap();
        let mut method = None;
        fdt.walk(|e| {
            if let Event::Prop {
                name: "method",
                value,
            } = e
            {
                method = Some(value);
            }
        })
        .unwrap();
        assert_eq!(method, Some(&b"hvc\0"[..]));
    }

    #[test]
    fn reservations_list_memreserve_entries() {
        let fdt = Fdt::new(VIRT).unwrap();
        assert_eq!(
            fdt.reservations().collect::<Vec<_>>(),
            [(0x4800_0000, 0x1000)]
        );
    }

    #[test]
    fn rejects_bad_magic() {
        let mut blob = VIRT.to_vec();
        blob[0] ^= 0xff;
        assert_eq!(Fdt::new(&blob).err(), Some(FdtError::BadMagic));
    }

    #[test]
    fn rejects_blob_shorter_than_totalsize() {
        assert_eq!(
            Fdt::new(&VIRT[..VIRT.len() - 1]).err(),
            Some(FdtError::Truncated)
        );
    }

    #[test]
    fn rejects_totalsize_smaller_than_the_header() {
        for total in [39u32, 0] {
            let mut blob = VIRT.to_vec();
            blob[4..8].copy_from_slice(&total.to_be_bytes());
            assert_eq!(Fdt::new(&blob).err(), Some(FdtError::Truncated), "{total}");
        }
    }

    #[test]
    fn rejects_empty_and_tiny_inputs() {
        assert_eq!(Fdt::new(&[]).err(), Some(FdtError::Truncated));
        assert_eq!(
            Fdt::new(&[0xd0, 0x0d, 0xfe, 0xed]).err(),
            Some(FdtError::Truncated)
        );
    }

    #[test]
    fn rejects_old_versions() {
        let mut blob = VIRT.to_vec();
        blob[20..24].copy_from_slice(&16u32.to_be_bytes());
        assert_eq!(
            Fdt::new(&blob).err(),
            Some(FdtError::UnsupportedVersion(16))
        );
    }

    #[test]
    fn walk_reports_unknown_token() {
        // The root node is empty-named: token (4) + "\0" padded to 4 = the first
        // property token of the root sits 8 bytes into the structure block.
        let mut blob = VIRT.to_vec();
        let first_prop = off_struct(&blob) + 8;
        assert_eq!(be32(&blob, first_prop).unwrap(), 3);
        blob[first_prop..first_prop + 4].copy_from_slice(&0x77u32.to_be_bytes());
        let fdt = Fdt::new(&blob).unwrap();
        assert_eq!(fdt.walk(|_| {}), Err(FdtError::BadToken(0x77)));
    }

    #[test]
    fn walk_reports_string_offset_out_of_range() {
        let mut blob = VIRT.to_vec();
        let nameoff = off_struct(&blob) + 8 + 8;
        blob[nameoff..nameoff + 4].copy_from_slice(&0xFFFF_FF00u32.to_be_bytes());
        let fdt = Fdt::new(&blob).unwrap();
        assert_eq!(fdt.walk(|_| {}), Err(FdtError::BadString));
    }

    #[test]
    fn total_size_from_header_reads_the_whole_size() {
        assert_eq!(total_size_from_header(&VIRT[..HEADER_SIZE]), Ok(VIRT.len()));
    }

    #[test]
    fn total_size_from_header_rejects_bad_magic_short_input_and_tiny_totals() {
        let mut bad = VIRT[..HEADER_SIZE].to_vec();
        bad[0] ^= 0xff;
        assert_eq!(total_size_from_header(&bad), Err(FdtError::BadMagic));
        assert_eq!(total_size_from_header(&VIRT[..6]), Err(FdtError::Truncated));
        let mut tiny = VIRT[..HEADER_SIZE].to_vec();
        tiny[4..8].copy_from_slice(&39u32.to_be_bytes());
        assert_eq!(total_size_from_header(&tiny), Err(FdtError::Truncated));
    }

    #[test]
    fn never_panics_on_any_single_corrupted_byte() {
        for i in 0..VIRT.len() {
            for delta in [0x01u8, 0x5a, 0xff] {
                let mut blob = VIRT.to_vec();
                blob[i] = blob[i].wrapping_add(delta);
                if let Ok(fdt) = Fdt::new(&blob) {
                    let _ = fdt.walk(|_| {});
                    let _ = fdt.reservations().count();
                }
            }
        }
    }

    #[test]
    fn too_deep_tree_is_an_error() {
        let nested = |levels| {
            let mut b = Builder::new();
            for _ in 0..levels {
                b = b.begin("n");
            }
            for _ in 0..levels {
                b = b.end();
            }
            b.finish()
        };
        let deepest = nested(MAX_DEPTH);
        assert_eq!(Fdt::new(&deepest).unwrap().walk(|_| {}), Ok(()));
        let deeper = nested(MAX_DEPTH + 1);
        assert_eq!(
            Fdt::new(&deeper).unwrap().walk(|_| {}),
            Err(FdtError::TooDeep)
        );
    }

    #[test]
    fn node_end_at_depth_zero_is_an_error() {
        let blob = Builder::new().begin("").end().end().finish();
        assert_eq!(
            Fdt::new(&blob).unwrap().walk(|_| {}),
            Err(FdtError::BadToken(TOKEN_END_NODE))
        );
    }

    #[test]
    fn block_end_inside_a_node_is_an_error() {
        let blob = Builder::new().begin("").begin("child").end().finish();
        assert_eq!(
            Fdt::new(&blob).unwrap().walk(|_| {}),
            Err(FdtError::Truncated)
        );
    }
}
