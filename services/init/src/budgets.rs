// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The page of the time budgets (`proto_init::status::budgets`, #1723): which budgets have a
//! cell, and which cell each one has.

use proto_init::status::budgets::{Budget, CELLS, Page};

use crate::table::{MAX_RECORDS, Record, START_DATA_MAX, budget_cpu, on_cpus};

const _: () = assert!(START_DATA_MAX <= u16::BITS as usize);

/// The cells of the budgets of a table: for each record the cell of its first budget, and which
/// of its budgets have a cell (those whose CPU the instance has, as init makes them).
pub struct Cells {
    first: [u8; MAX_RECORDS],
    made: [u16; MAX_RECORDS],
}

impl Cells {
    pub const NONE: Cells = Cells {
        first: [0; MAX_RECORDS],
        made: [0; MAX_RECORDS],
    };

    /// Describes on `page` each budget of `table` that init makes on a machine with the CPUs
    /// `up`, and publishes the page.
    pub fn describe(page: &Page, table: &[Record], up: u64) -> Cells {
        let mut cells = Cells::NONE;
        let mut next = 0;
        for (place, record) in table.iter().enumerate().take(MAX_RECORDS) {
            cells.first[place] = next as u8;
            let mask = on_cpus(record.cpus, up).0;
            for (index, b) in record.budgets.iter().enumerate().take(START_DATA_MAX) {
                let cpu = budget_cpu(record.log, mask, b.cpu);
                if mask >> cpu & 1 == 0 || next >= CELLS {
                    continue;
                }
                let mut budget = Budget {
                    cpu,
                    c_us: u32::try_from(b.c_ns / 1_000).unwrap_or(u32::MAX),
                    t_us: u32::try_from(b.t_ns / 1_000).unwrap_or(u32::MAX),
                    low: b.low,
                    counted: crate::overrun::reports(record.name).then_some((0, false)),
                    ..Budget::default()
                };
                for (to, from) in [
                    (&mut budget.record, record.name),
                    (&mut budget.budget, b.name),
                ] {
                    let n = from.len().min(to.len());
                    to[..n].copy_from_slice(&from.as_bytes()[..n]);
                }
                page.describe(next, &budget);
                cells.made[place] |= 1 << index;
                next += 1;
            }
        }
        page.publish(next);
        cells
    }

    /// The cell of budget `index` of the record at `place`.
    pub fn of(&self, place: usize, index: usize) -> Option<usize> {
        let made = *self.made.get(place)?;
        if index >= START_DATA_MAX || made >> index & 1 == 0 {
            return None;
        }
        let before = (made & ((1 << index) - 1)).count_ones();
        Some(usize::from(self.first[place]) + before as usize)
    }
}

/// The access of the process service's mapping of the page. The deliberate break
/// `break-budgets-write` gives it the right to write it.
pub fn reader_access() -> abi::Access {
    if cfg!(feature = "break-budgets-write") {
        abi::Access::ReadWrite
    } else {
        abi::Access::Read
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reader_of_the_page_may_only_read_it() {
        assert_eq!(
            reader_access(),
            abi::Access::Read,
            "the reader may only read"
        );
    }

    #[test]
    fn every_table_fits_on_the_page() {
        for table in crate::table::ALL_TABLES {
            let budgets: usize = table.iter().map(|r| r.budgets.len()).sum();
            assert!(budgets <= CELLS, "{budgets} budgets");
        }
    }

    #[test]
    fn each_budget_made_has_the_cell_that_names_it() {
        for table in crate::table::ALL_TABLES {
            for up in [0b1, 0b11, 0b1111] {
                let page = Page::new();
                let cells = Cells::describe(&page, table, up);
                let mut seen = 0;
                for (place, record) in table.iter().enumerate() {
                    for (index, b) in record.budgets.iter().enumerate() {
                        let Some(cell) = cells.of(place, index) else {
                            continue;
                        };
                        assert_eq!(cell, seen);
                        seen += 1;
                        let shown = page.read(cell).expect("a described cell");
                        assert_eq!(&shown.budget[..b.name.len()], b.name.as_bytes());
                        assert_eq!(u64::from(shown.t_us), b.t_ns / 1_000);
                        assert_eq!(shown.low, b.low);
                        assert!(up >> shown.cpu & 1 == 1, "a CPU the machine has");
                    }
                }
                assert_eq!(page.count(), Some(seen));
            }
        }
    }
}
