// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The page table of one program: one level, a 32 bit entry for each 4 KiB page of the GPU's
//! address space. An entry holds a page number of 24 bits, the valid bit 28 and the write bit 29
//! (Ewok, `V3D_MMU_PTE_*`). Bits 30 and 31 name large pages and stay zero.

/// The number of the physical page is below this (24 bits).
pub const PFN_LIMIT: u64 = 1 << 24;
pub const PTE_VALID: u32 = 1 << 28;
pub const PTE_WRITE: u32 = 1 << 29;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// Page 0 of the GPU's address space stays invalid, and so does physical page 0.
    PageZero,
    /// The page of the GPU's address space lies past the end of the table.
    OutOfTable,
    /// The physical page number does not fit 24 bits.
    PageNumber,
    /// The page of the GPU's address space is mapped already.
    Taken,
}

/// The entry for physical page `pfn`, writable when `write` is set.
pub fn entry(pfn: u64, write: bool) -> Result<u32, MapError> {
    if pfn == 0 {
        return Err(MapError::PageZero);
    }
    if pfn >= PFN_LIMIT {
        return Err(MapError::PageNumber);
    }
    let write = if write { PTE_WRITE } else { 0 };
    Ok(pfn as u32 | PTE_VALID | write)
}

/// A table in memory that the service owns. The entry of page `n` is `entries[n]`; the length of
/// the slice is the size of the program's address space in pages.
pub struct Table<'a> {
    entries: &'a mut [u32],
}

impl<'a> Table<'a> {
    /// Takes the memory of a table and makes every entry of it invalid.
    pub fn new(entries: &'a mut [u32]) -> Table<'a> {
        entries.fill(0);
        Table { entries }
    }

    /// Maps page `page` of the GPU's address space to physical page `pfn`. `write` is the right
    /// of the program to write the object the page belongs to.
    pub fn map(&mut self, page: usize, pfn: u64, write: bool) -> Result<(), MapError> {
        if page == 0 {
            return Err(MapError::PageZero);
        }
        let value = entry(pfn, write)?;
        let slot = self.entries.get_mut(page).ok_or(MapError::OutOfTable)?;
        if *slot != 0 {
            return Err(MapError::Taken);
        }
        *slot = value;
        Ok(())
    }

    /// Makes the entry of `page` invalid. The GPU can still hold it in its TLB until the next
    /// change of the table.
    pub fn unmap(&mut self, page: usize) -> Result<(), MapError> {
        let slot = self.entries.get_mut(page).ok_or(MapError::OutOfTable)?;
        *slot = 0;
        Ok(())
    }

    pub fn entries(&self) -> &[u32] {
        self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_holds_a_page_of_24_bits_and_never_a_large_page() {
        for pfn in [1, 2, 0x1234, PFN_LIMIT - 1] {
            for write in [false, true] {
                let value = entry(pfn, write).unwrap();
                assert_eq!(value & 0xc000_0000, 0, "bits 30 and 31 name large pages");
                assert_eq!(value & 0x0f00_0000, 0);
                assert_eq!(u64::from(value & 0x00ff_ffff), pfn);
                assert_eq!(value & PTE_VALID, PTE_VALID);
                assert_eq!(value & PTE_WRITE != 0, write);
            }
        }
        assert_eq!(entry(0, true), Err(MapError::PageZero));
        assert_eq!(entry(PFN_LIMIT, true), Err(MapError::PageNumber));
        let mut memory = [!0; 8];
        let mut table = Table::new(&mut memory);
        assert!(table.entries().iter().all(|&e| e == 0));
        assert_eq!(table.map(0, 5, true), Err(MapError::PageZero));
        assert_eq!(table.map(8, 5, true), Err(MapError::OutOfTable));
        assert_eq!(table.map(1, PFN_LIMIT, true), Err(MapError::PageNumber));
        table.map(1, 5, false).unwrap();
        assert_eq!(table.map(1, 6, true), Err(MapError::Taken));
        table.unmap(1).unwrap();
        assert_eq!(table.unmap(8), Err(MapError::OutOfTable));
        assert_eq!(table.entries()[1], 0);
    }
}
