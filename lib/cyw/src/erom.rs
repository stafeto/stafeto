// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The list of the cores of the chip (the enumeration ROM of its bus) and the size of its
//! memory. The words come from the chip through the window of the bus, which belongs to the
//! driver: these functions take them from a function and read nothing themselves.

/// The address of the first core, ChipCommon, whose first word names the chip.
pub const CHIPCOMMON_BASE: u32 = 0x1800_0000;
/// Where ChipCommon holds the address of the enumeration ROM.
pub const EROM_POINTER: u32 = 0xfc;
/// The addresses of the chip's bus a core or a wrapper may have.
pub const BUS: core::ops::Range<u32> = 0x1800_0000..0x1900_0000;

/// The identifiers of the cores the driver needs.
pub const CORE_CHIPCOMMON: u16 = 0x800;
pub const CORE_80211: u16 = 0x812;
pub const CORE_PMU: u16 = 0x827;
pub const CORE_SDIO: u16 = 0x829;
pub const CORE_ARM_CR4: u16 = 0x83e;
pub const CORE_GCI: u16 = 0x840;

/// The cores one list may hold and the words one list may take.
pub const CORES: usize = 24;
pub const WORDS: usize = 512;

/// The largest memory of a chip the driver takes, and where the memory of this one begins.
pub const MEMORY_MAX: u32 = 2 << 20;
pub const MEMORY_BASE: u32 = 0x19_8000;

/// Where the registers of the ARM core name its banks of memory.
pub const CR4_CAP: u32 = 0x04;
pub const CR4_BANK_INDEX: u32 = 0x40;
pub const CR4_BANK_INFO: u32 = 0x44;

const TYPE: u32 = 0xf;
const VALID: u32 = 1;
const COMPONENT: u32 = 1;
const MASTER_PORT: u32 = 3;
const ADDRESS: u32 = 5;
const ADDRESS_64: u32 = 8;
const END: u32 = 0xf;

const SLAVE_WRAPPER: u32 = 2;
const MASTER_WRAPPER: u32 = 3;
const SIZE_IN_DESCRIPTOR: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The first word of the chip reads as all ones or is no AXI bus.
    Chip,
    /// The word source gave up.
    Read,
    /// The list is longer than [`WORDS`] words.
    Words,
    /// The list holds more than [`CORES`] cores.
    Cores,
    /// A descriptor is not where the layout puts one.
    Layout,
    /// A core has an address outside [`BUS`], or a needed core lacks one.
    Address,
    /// A needed core is not in the list.
    Missing(u16),
    /// The banks add up to no memory or to more than [`MEMORY_MAX`].
    Memory,
}

/// The chip the first word of ChipCommon names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chip {
    pub id: u16,
    pub revision: u8,
}

pub fn chip(word: u32) -> Result<Chip, Error> {
    // Bits 28 to 31 name the bus; 1 is AXI, which is the one with an enumeration ROM.
    if word == u32::MAX || word >> 28 != 1 {
        return Err(Error::Chip);
    }
    Ok(Chip {
        id: word as u16,
        revision: (word >> 16) as u8 & 0xf,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Core {
    pub id: u16,
    pub revision: u8,
    /// The registers of the core, zero when it has none.
    pub base: u32,
    /// The wrapper that resets it, zero when it has none.
    pub wrapper: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Cores {
    list: [Core; CORES],
    count: usize,
}

impl Cores {
    pub fn list(&self) -> &[Core] {
        &self.list[..self.count]
    }

    pub fn find(&self, id: u16) -> Option<&Core> {
        self.list().iter().find(|c| c.id == id)
    }
}

/// The words of the list in order, with one step back and a bound.
struct Words<F> {
    next: F,
    held: Option<u32>,
    read: usize,
}

impl<F: FnMut(usize) -> Option<u32>> Words<F> {
    fn take(&mut self) -> Result<u32, Error> {
        if let Some(word) = self.held.take() {
            return Ok(word);
        }
        if self.read == WORDS {
            return Err(Error::Words);
        }
        let word = (self.next)(self.read).ok_or(Error::Read)?;
        self.read += 1;
        Ok(word)
    }

    fn back(&mut self, word: u32) {
        self.held = Some(word);
    }
}

/// The kind of a descriptor: an address descriptor carries the flag of a 64-bit address in the
/// bits of the kind.
fn kind(word: u32) -> u32 {
    let kind = word & TYPE;
    if kind & !ADDRESS_64 == ADDRESS {
        ADDRESS
    } else {
        kind
    }
}

/// The addresses of the registers and of the wrapper of the component whose header was read.
/// `None` for a component without addresses.
fn addresses<F: FnMut(usize) -> Option<u32>>(
    words: &mut Words<F>,
) -> Result<Option<(u32, u32)>, Error> {
    let first = words.take()?;
    let wrapper_type = match kind(first) {
        MASTER_PORT => MASTER_WRAPPER,
        ADDRESS => {
            words.back(first);
            SLAVE_WRAPPER
        }
        _ => {
            words.back(first);
            return Ok(None);
        }
    };
    let (mut base, mut wrapper) = (0, 0);
    loop {
        let word = loop {
            let word = words.take()?;
            match kind(word) {
                END => {
                    words.back(word);
                    return Ok(None);
                }
                ADDRESS => break word,
                COMPONENT => {
                    words.back(word);
                    return Ok(Some((base, wrapper)));
                }
                _ => {}
            }
        };
        if word & ADDRESS_64 != 0 {
            words.take()?;
        }
        let size = word >> 4 & 3;
        if size == SIZE_IN_DESCRIPTOR && words.take()? & ADDRESS_64 != 0 {
            words.take()?;
        }
        // Regions of 4 and 8 KiB alone are registers and wrappers.
        if size > 1 {
            continue;
        }
        let slave = word >> 6 & 3;
        let address = word & 0xffff_f000;
        if base == 0 && slave == 0 {
            base = address;
        }
        if wrapper == 0 && slave == wrapper_type {
            wrapper = address;
        }
        if base != 0 && wrapper != 0 {
            return Ok(Some((base, wrapper)));
        }
    }
}

/// Reads the list of cores: `word(n)` is the `n`-th word from the address at [`EROM_POINTER`].
/// The list has the ARM core and the SDIO core, or the call fails.
pub fn scan(word: impl FnMut(usize) -> Option<u32>) -> Result<Cores, Error> {
    let mut words = Words {
        next: word,
        held: None,
        read: 0,
    };
    let mut cores = Cores {
        list: [Core::default(); CORES],
        count: 0,
    };
    loop {
        let first = words.take()?;
        if kind(first) == END {
            break;
        }
        if first & VALID == 0 || kind(first) != COMPONENT {
            continue;
        }
        let id = (first >> 8) as u16 & 0xfff;
        let second = words.take()?;
        if second & TYPE != COMPONENT {
            return Err(Error::Layout);
        }
        let ports = (second >> 14 & 0x1f) + (second >> 19 & 0x1f);
        if ports == 0 && id != CORE_PMU && id != CORE_GCI {
            continue;
        }
        let Some((base, wrapper)) = addresses(&mut words)? else {
            continue;
        };
        if !cfg!(feature = "break-erom-bounds")
            && [base, wrapper].iter().any(|&a| a != 0 && !BUS.contains(&a))
        {
            return Err(Error::Address);
        }
        if cores.count == CORES {
            return Err(Error::Cores);
        }
        cores.list[cores.count] = Core {
            id,
            revision: (second >> 24) as u8,
            base,
            wrapper,
        };
        cores.count += 1;
    }
    // The driver writes to the registers and the wrappers of these two.
    for id in [CORE_SDIO, CORE_ARM_CR4] {
        match cores.find(id) {
            None => return Err(Error::Missing(id)),
            Some(core) if core.base == 0 || core.wrapper == 0 => return Err(Error::Address),
            Some(_) => {}
        }
    }
    Ok(cores)
}

/// The number of banks of memory the capability register of the ARM core tells.
pub fn banks(capability: u32) -> u32 {
    (capability & 0xf) + (capability >> 4 & 0xf)
}

/// The size of the memory: `info(n)` writes `n` to the bank index and reads the bank info.
pub fn memory_size(
    capability: u32,
    mut info: impl FnMut(u32) -> Option<u32>,
) -> Result<u32, Error> {
    let mut size = 0;
    for bank in 0..banks(capability) {
        let word = info(bank).ok_or(Error::Read)?;
        let unit = if word & 0x200 != 0 { 1 << 10 } else { 8 << 10 };
        // At most 30 banks of 128 units of 8 KiB: the sum cannot overflow.
        size += ((word & 0x7f) + 1) * unit;
    }
    if size == 0 || size > MEMORY_MAX {
        return Err(Error::Memory);
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(id: u16, revision: u8, wrappers: u32) -> [u32; 2] {
        [
            u32::from(id) << 8 | COMPONENT,
            u32::from(revision) << 24 | wrappers << 14 | COMPONENT,
        ]
    }

    fn region(address: u32, slave: u32) -> u32 {
        address | slave << 6 | ADDRESS
    }

    /// A list made up after the layout: ChipCommon without wrapper of its own, the SDIO core
    /// and the ARM core with registers and a wrapper of a master port.
    fn list() -> Vec<u32> {
        let mut words = vec![];
        words.extend(header(CORE_CHIPCOMMON, 54, 1));
        words.extend([MASTER_PORT, region(0x1800_0000, 0)]);
        words.extend([region(0x1810_0000, MASTER_WRAPPER)]);
        words.extend(header(0xfff, 0, 0));
        words.extend(header(CORE_SDIO, 21, 1));
        words.extend([region(0x1800_2000, 0), region(0x1810_2000, SLAVE_WRAPPER)]);
        words.extend(header(CORE_ARM_CR4, 7, 1));
        words.extend([
            MASTER_PORT,
            region(0x1800_3000, 0),
            // A region of another size, described in the next word, is passed over.
            0x1900_0000 | 3 << 4 | ADDRESS,
            0x0010_0000,
            region(0x1810_3000, MASTER_WRAPPER),
        ]);
        words.push(END);
        words
    }

    fn scan_words(words: &[u32]) -> Result<Cores, Error> {
        scan(|n| words.get(n).copied())
    }

    #[test]
    fn the_cores_of_a_list_have_their_addresses() {
        let cores = scan_words(&list()).unwrap();
        assert_eq!(cores.list().len(), 3);
        assert_eq!(
            cores.find(CORE_ARM_CR4),
            Some(&Core {
                id: CORE_ARM_CR4,
                revision: 7,
                base: 0x1800_3000,
                wrapper: 0x1810_3000
            })
        );
        assert_eq!(cores.find(CORE_SDIO).unwrap().wrapper, 0x1810_2000);
    }

    #[test]
    fn a_core_outside_the_bus_is_refused() {
        let mut words = list();
        let at = words
            .iter()
            .position(|&w| w == region(0x1800_2000, 0))
            .unwrap();
        words[at] = region(0x2000_0000, 0);
        assert_eq!(
            scan_words(&words).map(|_| ()),
            Err(Error::Address),
            "a core outside the bus was taken"
        );
    }

    #[test]
    fn a_needed_core_has_registers_and_a_wrapper() {
        for address in [
            region(0x1800_2000, 0),
            region(0x1810_2000, SLAVE_WRAPPER),
            region(0x1800_3000, 0),
            region(0x1810_3000, MASTER_WRAPPER),
        ] {
            let mut words = list();
            let at = words.iter().position(|&w| w == address).unwrap();
            words[at] = address & 0xfff;
            assert!(scan_words(&words).is_err(), "{at}");
        }
        let mut words = vec![];
        words.extend(header(CORE_SDIO, 21, 1));
        words.extend([region(0x1800_2000, 0), region(0x1810_2000, SLAVE_WRAPPER)]);
        words.extend(header(CORE_ARM_CR4, 7, 1));
        words.extend([region(0x1800_3000, 0)]);
        words.extend(header(CORE_CHIPCOMMON, 54, 0));
        words.push(END);
        assert_eq!(
            scan_words(&words).map(|_| ()),
            Err(Error::Address),
            "a needed core with no wrapper was taken"
        );
    }

    #[test]
    fn a_list_has_an_end_and_the_needed_cores() {
        assert_eq!(scan(|_| Some(0)).map(|_| ()), Err(Error::Words));
        assert_eq!(scan(|_| None).map(|_| ()), Err(Error::Read));
        assert_eq!(
            scan_words(&[END]).map(|_| ()),
            Err(Error::Missing(CORE_SDIO))
        );
        let words = list();
        for end in 0..words.len() {
            assert!(scan_words(&words[..end]).is_err(), "cut at {end}");
        }
    }

    #[test]
    fn a_list_of_too_many_cores_is_refused() {
        let mut words = vec![];
        for _ in 0..=CORES {
            words.extend(header(CORE_SDIO, 1, 1));
            words.extend([region(0x1800_2000, 0), region(0x1810_2000, SLAVE_WRAPPER)]);
        }
        words.push(END);
        assert_eq!(scan_words(&words).map(|_| ()), Err(Error::Cores));
    }

    #[test]
    fn the_chip_of_the_board_is_named() {
        assert_eq!(
            chip(0x1526_4345),
            Ok(Chip {
                id: 0x4345,
                revision: 6
            })
        );
        assert_eq!(chip(u32::MAX), Err(Error::Chip));
        assert_eq!(chip(0x0526_4345), Err(Error::Chip));
    }

    #[test]
    fn the_banks_add_up_within_the_limit() {
        // Five banks of 160 KiB.
        assert_eq!(memory_size(0x32, |_| Some(19)), Ok(5 * 20 * 8192));
        assert_eq!(memory_size(0x01, |_| Some(0x200 | 7)), Ok(8 << 10));
        assert_eq!(memory_size(0, |_| Some(1)), Err(Error::Memory));
        assert_eq!(memory_size(0xff, |_| Some(127)), Err(Error::Memory));
        assert_eq!(memory_size(1, |_| None), Err(Error::Read));
    }
}
