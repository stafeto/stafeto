// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Turns the two BDF files of Spleen (third-party/spleen) into the glyph tables of the library:
//! the code points in ascending order and one `u16` per row of each glyph, the leftmost pixel in
//! the highest bit.

use std::fmt::Write;
use std::path::PathBuf;

fn main() {
    let fonts = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../third-party/spleen");
    let mut out = String::new();
    for (name, width, height) in [("SMALL", 8, 16), ("LARGE", 12, 24)] {
        let path = fonts.join(format!("spleen-{width}x{height}.bdf"));
        println!("cargo::rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(&path).unwrap();
        let (codes, rows) = parse(&text, width, height);
        writeln!(
            out,
            "static {name}_CODES: [u16; {}] = {codes:?};",
            codes.len()
        )
        .unwrap();
        writeln!(out, "static {name}_ROWS: [u16; {}] = {rows:?};", rows.len()).unwrap();
    }
    let dest = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("glyphs.rs");
    std::fs::write(dest, out).unwrap();
}

/// Every glyph fills the whole cell (the fonts are of that kind, and a glyph of another box
/// stops the build).
fn parse(text: &str, width: usize, height: usize) -> (Vec<u16>, Vec<u16>) {
    let mut codes = Vec::new();
    let mut rows = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(code) = line.strip_prefix("ENCODING ") {
            let code: u16 = code.parse().unwrap();
            assert!(
                codes.last().is_none_or(|&last| last < code),
                "order at {code}"
            );
            codes.push(code);
        } else if let Some(bbx) = line.strip_prefix("BBX ") {
            let cell = format!("{width} {height} 0 ");
            assert!(bbx.starts_with(&cell), "glyph box {bbx}");
        } else if line == "BITMAP" {
            let digits = width.div_ceil(8) * 2;
            for _ in 0..height {
                let row = lines.next().unwrap();
                assert_eq!(row.len(), digits, "glyph row {row}");
                let bits = u16::from_str_radix(row, 16).unwrap();
                rows.push(bits << (16 - 4 * digits));
            }
            assert_eq!(lines.next(), Some("ENDCHAR"));
        }
    }
    assert_eq!(rows.len(), codes.len() * height);
    (codes, rows)
}
