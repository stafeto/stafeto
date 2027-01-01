// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The mark of the layer client in the programs of a layered image. Every POSIX program of an image
//! whose table has the layer service must send the paths of the root to it: the feature `layer` of
//! `posix-crt` (`tools/layer-features.txt`) puts the symbol `stafeto_layer_client` into a static
//! program and into `libc.so`, which the dynamic programs share. A program built without the feature
//! would serve the root from the file service alone, and its writes would meet the guard of that
//! service. `llvm-nm` reads the symbol in each program before it is put in the image.

use std::path::Path;
use std::process::Command;

/// The symbol `posix_abi::layer` defines.
pub const SYMBOL: &str = "stafeto_layer_client";

/// Whether the output of `llvm-nm` lists `SYMBOL` as defined (a line `<address> <kind> <name>` whose
/// kind is not `U`).
pub fn lists(nm: &str) -> bool {
    nm.lines().any(|line| {
        let mut words = line.split_whitespace();
        matches!(
            (words.next(), words.next(), words.next(), words.next()),
            (Some(_), Some(kind), Some(SYMBOL), None) if kind != "U" && kind != "u"
        )
    })
}

/// The modules whose symbols are the layer client in a program: the client of the layer service, the
/// data client under it with the window of its large calls, and the parts of the protocol crates that
/// they carry.
const CLIENT_MODULES: [&str; 10] = [
    "posix_abi::layer::",
    "posix_abi::data::",
    "posix_abi::datawin::",
    "posix_fs::layer",
    "posix_fs::data",
    // The marks of written files: free functions, and methods, which `llvm-nm -C` writes with
    // the type in angle brackets.
    "posix_fs::written",
    "<posix_fs::written::",
    "proto_fs::names",
    "proto_data",
    "proto_layer",
];

/// The bytes the client's symbols take in the output of `llvm-nm --defined-only -S -C`: the lines
/// `<address> <size> <kind> <name>` whose name begins with one of `CLIENT_MODULES`.
pub fn client_bytes(nm: &str) -> u64 {
    nm.lines()
        .filter_map(|line| {
            let mut words = line.splitn(4, ' ');
            let (_, size, _, name) = (words.next()?, words.next()?, words.next()?, words.next()?);
            CLIENT_MODULES
                .iter()
                .any(|m| name.starts_with(m))
                .then(|| u64::from_str_radix(size, 16).ok())
                .flatten()
        })
        .sum()
}

/// The pages the client's symbols fill.
pub fn client_pages(nm: &str) -> u64 {
    client_bytes(nm).div_ceil(4096)
}

/// `path` (a static program) carries a client that fits the pages the tables of the layered images
/// give each process for it (`proto_fs::names::CLIENT_PAGES`): a client that grew past them takes
/// the room of the programs it was not counted in.
pub fn check_pages(path: &Path) -> Result<(), String> {
    let output = Command::new(crate::llvm_tool("llvm-nm")?)
        .args(["--defined-only", "-S", "-C"])
        .arg(path)
        .output()
        .map_err(|e| format!("llvm-nm: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "llvm-nm {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let pages = client_pages(&String::from_utf8_lossy(&output.stdout));
    if pages > proto_fs::names::CLIENT_PAGES {
        return Err(format!(
            "{}: the layer client takes {pages} pages of the program, the tables of the layered images allow {} (proto_fs::names::CLIENT_PAGES): measure the growth of the loaded segments against the RAM root and raise the constant (docs/layers.md)",
            path.display(),
            proto_fs::names::CLIENT_PAGES
        ));
    }
    Ok(())
}

/// `path` defines the symbol: in its symbol table when it is a static program, in its dynamic one
/// (`libc.so`) when `dynamic`.
pub fn check(path: &Path, dynamic: bool) -> Result<(), String> {
    let mut cmd = Command::new(crate::llvm_tool("llvm-nm")?);
    cmd.arg("--defined-only");
    if dynamic {
        cmd.arg("-D");
    }
    let output = cmd
        .arg(path)
        .output()
        .map_err(|e| format!("llvm-nm: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "llvm-nm {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if lists(&String::from_utf8_lossy(&output.stdout)) {
        return Ok(());
    }
    Err(format!(
        "{}: no {SYMBOL}: the program is built without the feature `layer` of posix-crt, in an image that has the layer service",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The symbol is found as a defined one in any section, and an undefined reference, a longer
    /// name and a name that only contains it are not the mark. (The planted fault: `lists` true for
    /// every output.)
    #[test]
    fn the_client_is_the_sum_of_its_symbols() {
        let nm = "0000000000210a08 0000000000000008 D stafeto_layer_client\n\
                  0000000000000100 0000000000009488 d posix_abi::layer::DIRS\n\
                  0000000000000200 0000000000004288 d posix_abi::data::LISTINGS\n\
                  0000000000000300 0000000000000100 t posix_abi::sockets::send\n\
                  0000000000000400 0000000000000010 t posix_fs::layer::Listing::new\n\
                  0000000000000500 0000000000000001 t <posix_fs::written::Written>::wrote\n";
        assert_eq!(client_bytes(nm), 0x9488 + 0x4288 + 0x10 + 1);
        assert_eq!(client_pages(nm), 14);
        assert_eq!(client_bytes(""), 0);
        assert_eq!(client_bytes("garbage\n"), 0);
    }

    #[test]
    fn the_mark_is_a_defined_symbol_of_that_name() {
        assert!(lists("0000000000210a08 D stafeto_layer_client\n"));
        assert!(lists(
            "0000000000211000 r stafeto_layer_client\n0000 T main\n"
        ));
        assert!(lists("0000000000210a08 B stafeto_layer_client"));
        assert!(!lists("                 U stafeto_layer_client\n"));
        assert!(!lists("0000000000210a08 D stafeto_layer_client_more\n"));
        assert!(!lists("0000000000210a08 D not_stafeto_layer_client\n"));
        assert!(!lists(""));
        assert!(!lists("0000000000210a08 T main\n"));
    }
}
