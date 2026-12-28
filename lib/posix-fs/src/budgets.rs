// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The text of `/proc/budgets`: a header line and a line for each time budget of the services.
//! The service and the budget go by their names; `overruns` and `spell` are `-` for a budget
//! whose overruns are not counted.

use core::fmt::{self, Write};

use proto_process::SystemBudget;

/// The first line of the file.
pub const HEADER: &str = "service budget cpu c_us t_us low overruns spell\n";
/// The pages of 4096 bytes the file may take: a test holds that the longest rows of a full page
/// of init's budgets fit.
pub const PAGES: usize = 2;

/// The name in `bytes`, which has zeros after it; `?` for one that is no text.
fn name(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..end]).unwrap_or("?")
}

/// The line of `b`.
pub fn line(out: &mut impl Write, b: &SystemBudget) -> fmt::Result {
    write!(
        out,
        "{} {} {} {} {} {} ",
        name(&b.service),
        name(&b.budget),
        b.cpu,
        b.c_us,
        b.t_us,
        b.low
    )?;
    match b.counted {
        Some((total, spell)) => writeln!(out, "{total} {}", u32::from(spell)),
        None => writeln!(out, "- -"),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use proto_init::status::budgets::CELLS;
    use std::string::String;

    use super::*;

    #[test]
    fn the_longest_file_is_not_cut() {
        let longest = SystemBudget {
            service: [b's'; proto_wire::NAME_LEN],
            budget: [b'b'; proto_wire::NAME_LEN],
            cpu: u32::from(u8::MAX),
            c_us: u32::MAX,
            t_us: u32::MAX,
            low: u32::from(u8::MAX),
            counted: Some((u64::MAX, true)),
        };
        let mut text = String::from(HEADER);
        for _ in 0..CELLS {
            line(&mut text, &longest).unwrap();
        }
        assert!(text.len() > 4096, "one page holds it: {}", text.len());
        assert!(text.len() <= PAGES * 4096, "cut: {}", text.len());
    }

    #[test]
    fn a_budget_that_is_not_counted_has_no_figures() {
        let mut b = SystemBudget {
            cpu: 1,
            c_us: 500,
            t_us: 1_000,
            low: 3,
            ..SystemBudget::default()
        };
        b.service[..3].copy_from_slice(b"net");
        b.budget[..2].copy_from_slice(b"rx");
        let mut text = String::new();
        line(&mut text, &b).unwrap();
        assert_eq!(text, "net rx 1 500 1000 3 - -\n");
    }
}
