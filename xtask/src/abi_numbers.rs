// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The part `numbers` of the fingerprint of the ABI (abi_fingerprint.rs): what a program passes to
//! the kernel and to the services, read from the sources of `lib/abi` and of the protocol crates.
//! It holds every public constant, the variants of every public enum and the fields of every
//! public struct in the order of the source, and for `lib/abi` the functions that lay a record
//! out in registers. A moved field, a new method number and a changed layout version each change
//! the part.
//!
//! And `packages/methods.txt`: the version of each protocol with the numbers of its methods. A
//! method added under a version that is recorded already is a fault (proto/wire).

use quote::ToTokens;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use syn::visit_mut::{self, VisitMut};

/// The functions of `lib/abi` whose bodies are the layout of a record.
const LAYOUT_FNS: [&str; 3] = ["to_words", "from_words", "write_words"];

/// Takes the documentation away: it is no part of an interface.
struct NoDocs;

impl VisitMut for NoDocs {
    fn visit_attributes_mut(&mut self, attrs: &mut Vec<syn::Attribute>) {
        attrs.retain(|a| !a.path().is_ident("doc"));
    }
}

fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("test")
            || (a.path().is_ident("cfg") && a.parse_args::<syn::Ident>().is_ok_and(|i| i == "test"))
    })
}

fn line(at: &str, mut item: syn::Item, out: &mut Vec<String>) {
    NoDocs.visit_item_mut(&mut item);
    out.push(format!("{at}: {}", item.to_token_stream()));
}

fn items(at: &str, list: &[syn::Item], layouts: bool, out: &mut Vec<String>) {
    let public = |v: &syn::Visibility| matches!(v, syn::Visibility::Public(_));
    for item in list {
        match item {
            syn::Item::Const(c) if public(&c.vis) => line(at, item.clone(), out),
            syn::Item::Enum(e) if public(&e.vis) && !test_only(&e.attrs) => {
                line(at, item.clone(), out)
            }
            syn::Item::Struct(s) if public(&s.vis) && !test_only(&s.attrs) => {
                line(at, item.clone(), out)
            }
            syn::Item::Mod(m) if !test_only(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    items(&format!("{at}::{}", m.ident), inner, layouts, out);
                }
            }
            syn::Item::Impl(i) if !test_only(&i.attrs) => {
                let of = format!("{at}::{}", i.self_ty.to_token_stream());
                for member in &i.items {
                    match member {
                        syn::ImplItem::Const(c) if public(&c.vis) => {
                            let mut c = c.clone();
                            NoDocs.visit_impl_item_const_mut(&mut c);
                            out.push(format!("{of}: {}", c.to_token_stream()));
                        }
                        syn::ImplItem::Fn(f)
                            if layouts && LAYOUT_FNS.iter().any(|n| f.sig.ident == n) =>
                        {
                            let mut f = f.clone();
                            visit_mut::visit_impl_item_fn_mut(&mut NoDocs, &mut f);
                            out.push(format!("{of}: {}", f.to_token_stream()));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// The lines of one source file, named `at`.
pub fn source_lines(at: &str, text: &str, layouts: bool) -> Result<Vec<String>, String> {
    let file = syn::parse_file(text).map_err(|e| format!("abi: {at}: {e}"))?;
    let mut out = Vec::new();
    items(at, &file.items, layouts, &mut out);
    Ok(out)
}

/// The sources under `dir/src` that are not tests, in the order of their names.
fn sources(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    let mut walk = vec![dir.join("src")];
    while let Some(at) = walk.pop() {
        for entry in std::fs::read_dir(&at).map_err(|e| format!("{}: {e}", at.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests" || name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            if path.is_dir() {
                walk.push(path);
            } else if name.ends_with(".rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The lines of the part `numbers`: `lib/abi` and the protocol crates of the layer.
pub fn numbers_lines(tree: &Path, protos: &[(String, PathBuf)]) -> Result<Vec<String>, String> {
    let mut crates = vec![("abi".to_string(), tree.join("lib/abi"))];
    crates.extend(protos.iter().cloned());
    let mut out = Vec::new();
    for (name, dir) in &crates {
        for path in sources(dir)? {
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            out.extend(source_lines(name, &text, name == "abi")?);
        }
    }
    // The order of the files and of the items in them is no part of the interface.
    out.sort();
    out.dedup();
    Ok(out)
}

/// A protocol's version and the numbers of its methods.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Methods {
    pub version: u64,
    pub numbers: Vec<u64>,
}

/// The variants of the public enums of `text` whose names end with `Method`.
pub fn method_numbers(at: &str, text: &str) -> Result<Vec<u64>, String> {
    let file = syn::parse_file(text).map_err(|e| format!("abi: {at}: {e}"))?;
    let mut out = Vec::new();
    for item in &file.items {
        let syn::Item::Enum(e) = item else { continue };
        if !e.ident.to_string().ends_with("Method") {
            continue;
        }
        for v in &e.variants {
            let number = match &v.discriminant {
                Some((
                    _,
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Int(n),
                        ..
                    }),
                )) => n.base10_parse::<u64>().map_err(|e| e.to_string())?,
                _ => return Err(format!("abi: {at}: {}::{} has no number", e.ident, v.ident)),
            };
            out.push(number);
        }
    }
    out.sort();
    Ok(out)
}

/// Every protocol of `proto/` that has methods.
pub fn methods_of(tree: &Path) -> Result<BTreeMap<String, Methods>, String> {
    let proto = tree.join("proto");
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(&proto).map_err(|e| format!("{}: {e}", proto.display()))? {
        let dir = entry.map_err(|e| e.to_string())?.path();
        let Some(name) = dir.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        let lib = dir.join("src/lib.rs");
        let Ok(text) = std::fs::read_to_string(&lib) else {
            continue;
        };
        let numbers = method_numbers(&name, &text)?;
        if numbers.is_empty() {
            continue;
        }
        let version = crate::abi_fingerprint::version_of(&text)
            .ok_or_else(|| format!("abi: {name} has methods and no VERSION"))?;
        out.insert(name, Methods { version, numbers });
    }
    Ok(out)
}

pub fn render(all: &BTreeMap<String, Methods>) -> String {
    let mut out = String::from(
        "# protocol, version, the numbers of its methods (cargo xtask abi --update)\n",
    );
    for (name, m) in all {
        out.push_str(&format!("{name} {}", m.version));
        for n in &m.numbers {
            out.push_str(&format!(" {n}"));
        }
        out.push('\n');
    }
    out
}

pub fn parse(text: &str) -> Result<BTreeMap<String, Methods>, String> {
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let mut words = line.split_whitespace();
        let bad = || format!("methods.txt: {line:?} is no line of a protocol");
        let name = words.next().ok_or_else(bad)?;
        let mut numbers = words
            .map(|w| w.parse::<u64>().map_err(|_| bad()))
            .collect::<Result<Vec<_>, _>>()?;
        if numbers.is_empty() {
            return Err(bad());
        }
        let version = numbers.remove(0);
        out.insert(name.to_string(), Methods { version, numbers });
    }
    Ok(out)
}

/// The faults of going from the record `old` to `now`: a set of methods that changed under the
/// version that was recorded, or a version that went back.
pub fn unraised(old: &BTreeMap<String, Methods>, now: &BTreeMap<String, Methods>) -> Vec<String> {
    let mut faults = Vec::new();
    for (name, m) in now {
        let Some(before) = old.get(name) else {
            continue;
        };
        if before.numbers != m.numbers && m.version <= before.version {
            faults.push(format!(
                "the methods of {name} changed under version {}: raise VERSION of proto/{name}",
                m.version
            ));
        } else if m.version < before.version {
            faults.push(format!("the version of {name} went back"));
        }
    }
    faults
}

pub fn file_path(tree: &Path) -> PathBuf {
    tree.join("packages/methods.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str = "pub const N: u32 = 7;\n\
        /// Doc.\n\
        pub struct Record { pub a: u64, pub b: u64 }\n\
        impl Record { pub fn to_words(&self) -> [u64; 2] { [self.a, self.b] } }\n\
        #[cfg(test)] mod tests { pub const HIDDEN: u32 = 1; }\n";

    #[test]
    fn a_moved_field_changes_the_lines_and_a_comment_does_not() {
        let lines = |text: &str| source_lines("abi", text, true).unwrap();
        let now = lines(RECORD);
        assert_eq!(now.len(), 3, "{now:?}");
        assert_eq!(now, lines(&RECORD.replace("Doc.", "Other words.")));
        assert_ne!(
            now,
            lines(&RECORD.replace("pub a: u64, pub b: u64", "pub b: u64, pub a: u64"))
        );
        assert_ne!(
            now,
            lines(&RECORD.replace("[self.a, self.b]", "[self.b, self.a]"))
        );
        assert_ne!(now, lines(&RECORD.replace("= 7", "= 8")));
    }

    /// The break on the sources themselves: two fields of a record of the kernel change places.
    #[test]
    fn a_field_of_a_kernel_record_that_moves_is_caught() {
        let text = std::fs::read_to_string(crate::root().join("lib/abi/src/lib.rs")).unwrap();
        let moved = text.replacen(
            "    pub masked: bool,\n    pub edge: bool,\n",
            "    pub edge: bool,\n    pub masked: bool,\n",
            1,
        );
        assert_ne!(moved, text, "the record of the break is gone");
        assert_ne!(
            source_lines("abi", &text, true).unwrap(),
            source_lines("abi", &moved, true).unwrap()
        );
    }

    #[test]
    fn the_numbers_hold_what_the_kernel_and_the_pages_are_called_by() {
        let tree = crate::root();
        let protos: Vec<(String, PathBuf)> = ["loader", "clock", "process", "net"]
            .iter()
            .map(|n| (format!("proto-{n}"), tree.join("proto").join(n)))
            .collect();
        let all = numbers_lines(&tree, &protos).unwrap().join("\n");
        for held in [
            "enum Call",
            "struct IrqInfo",
            "fn to_words",
            "const START_VERSION",
            "const LAYOUT_VERSION",
            "const PAGE_VERSION",
            "const VERSION : u32",
            "enum Method",
        ] {
            assert!(all.contains(held), "{held}");
        }
    }

    fn one(version: u64, numbers: &[u64]) -> BTreeMap<String, Methods> {
        BTreeMap::from([(
            "net".to_string(),
            Methods {
                version,
                numbers: numbers.to_vec(),
            },
        )])
    }

    #[test]
    fn a_method_added_without_a_version_is_a_fault() {
        assert_eq!(
            unraised(&one(2, &[1, 2]), &one(2, &[1, 2])),
            Vec::<String>::new()
        );
        assert_eq!(
            unraised(&one(2, &[1, 2]), &one(3, &[1, 2, 3])),
            Vec::<String>::new()
        );
        assert_eq!(unraised(&one(2, &[1, 2]), &one(2, &[1, 2, 3])).len(), 1);
        assert_eq!(unraised(&one(2, &[1, 2]), &one(2, &[1])).len(), 1);
        assert_eq!(unraised(&one(3, &[1]), &one(2, &[1])).len(), 1);
        assert_eq!(parse(&render(&one(2, &[1, 2]))).unwrap(), one(2, &[1, 2]));
    }

    /// The record of the methods is that of the sources. A message added to a protocol fails
    /// here; `cargo xtask abi --update` writes the record once the version is raised.
    #[test]
    fn the_record_of_the_methods_is_that_of_the_sources() {
        let tree = crate::root();
        let recorded = parse(&std::fs::read_to_string(file_path(&tree)).unwrap()).unwrap();
        assert_eq!(
            methods_of(&tree).unwrap(),
            recorded,
            "raise the VERSION of the protocol that changed and run cargo xtask abi --update"
        );
    }
}
