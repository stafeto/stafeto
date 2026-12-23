// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The Ethernet address of an alias of the device tree (stafeto-design
//! tasks/2026-12-22-pi5-ethernet-design.md, 12.1). The firmware writes the
//! address into the tree it gives the kernel; init reads it from its copy
//! (abi::INIT_DEVICE_TREE) and appends it to the arguments of the record that
//! names the alias (`table::Record::mac_alias`). The tree comes from the
//! firmware, and the reader takes any bytes: what it cannot read gives no
//! address.

use kboot::fdt::{Event, Fdt};

/// The bytes of an Ethernet address.
pub const ADDRESS_LEN: usize = 6;

/// The address of the node that `/aliases/<alias>` of the tree in `tree`
/// names: its `local-mac-address`, or its `mac-address` when it has no
/// `local-mac-address`. None for a tree that does not parse, for no such
/// alias or node, and for a value that is no address of one station: another
/// length, all zeros or a group address.
pub fn address(tree: &[u8], alias: &str) -> Option<[u8; ADDRESS_LEN]> {
    let fdt = Fdt::new(tree).ok()?;
    let path = alias_path(&fdt, alias)?;
    let [local, other] = properties(&fdt, path)?;
    let value: [u8; ADDRESS_LEN] = local.or(other)?.try_into().ok()?;
    (value != [0; ADDRESS_LEN] && value[0] & 1 == 0).then_some(value)
}

/// The path that `/aliases/<alias>` holds, without its leading slash.
fn alias_path<'a>(fdt: &Fdt<'a>, alias: &str) -> Option<&'a str> {
    let mut depth = 0;
    let mut aliases = false;
    let mut found = None;
    fdt.walk(|event| match event {
        Event::BeginNode { name, depth: at } => {
            depth = at;
            aliases = at == 2 && name == "aliases";
        }
        Event::EndNode => {
            depth -= 1;
            aliases = false;
        }
        Event::Prop { name, value } => {
            if aliases && depth == 2 && name == alias {
                found = found.or(Some(value));
            }
        }
    })
    .ok()?;
    let (&end, text) = found?.split_last()?;
    let path = core::str::from_utf8(text).ok()?.strip_prefix('/')?;
    (end == 0 && !path.is_empty()).then_some(path)
}

/// `local-mac-address` and `mac-address` of the node at `path`, the first of
/// each; None for a tree that does not walk to its end.
fn properties<'a>(fdt: &Fdt<'a>, path: &str) -> Option<[Option<&'a [u8]>; 2]> {
    let length = path.split('/').count();
    // The depth of the walk (the root has 1) and the count of the parts of
    // the path that the open nodes match, from the top.
    let (mut depth, mut matched) = (0, 0);
    let mut found = [None; 2];
    fdt.walk(|event| match event {
        Event::BeginNode { name, depth: at } => {
            depth = at;
            if at >= 2 && matched == at - 2 && path.split('/').nth(at - 2) == Some(name) {
                matched += 1;
            }
        }
        Event::EndNode => {
            if depth >= 2 && matched == depth - 1 {
                matched -= 1;
            }
            depth -= 1;
        }
        Event::Prop { name, value } => {
            if matched == length && depth == length + 1 {
                let slot = match name {
                    "local-mac-address" => 0,
                    "mac-address" => 1,
                    _ => return,
                };
                found[slot] = found[slot].or(Some(value));
            }
        }
    })
    .ok()?;
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kboot::fdt::Builder;

    const ADDRESS: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
    const OTHER: [u8; 6] = [0x02, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0];
    const PATH: &[u8] = b"/bus/ethernet@100000\0";

    /// A tree with `/aliases/ethernet0` = `path` and the node
    /// `/bus/ethernet@100000` with `props`, between neighbours that hold
    /// other addresses.
    fn tree(path: &[u8], props: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = Builder::new()
            .begin("")
            .begin("aliases")
            .prop("ethernet0", path)
            .end()
            .begin("ethernet@100000")
            .prop("local-mac-address", &OTHER)
            .end()
            .begin("bus")
            .prop("local-mac-address", &OTHER)
            .begin("ethernet@200000")
            .prop("local-mac-address", &OTHER)
            .end()
            .begin("ethernet@100000");
        for (name, value) in props {
            b = b.prop(name, value);
        }
        b.begin("phy")
            .prop("local-mac-address", &OTHER)
            .end()
            .end()
            .end()
            .end()
            .finish()
    }

    fn read(path: &[u8], props: &[(&str, &[u8])]) -> Option<[u8; 6]> {
        address(&tree(path, props), "ethernet0")
    }

    #[test]
    fn the_address_of_the_aliased_node() {
        assert_eq!(
            read(PATH, &[("local-mac-address", &ADDRESS)]),
            Some(ADDRESS)
        );
        assert_eq!(read(PATH, &[("mac-address", &ADDRESS)]), Some(ADDRESS));
        // `local-mac-address` goes first, wherever it stands.
        let both: [(&str, &[u8]); 2] = [("mac-address", &OTHER), ("local-mac-address", &ADDRESS)];
        assert_eq!(read(PATH, &both), Some(ADDRESS));
    }

    #[test]
    fn no_address_without_the_alias_the_node_or_the_property() {
        let props: [(&str, &[u8]); 1] = [("local-mac-address", &ADDRESS)];
        assert_eq!(address(&tree(PATH, &props), "ethernet1"), None);
        for path in [
            &b"/bus/ethernet@300000\0"[..],
            b"/bus/ethernet@100000/none\0",
            b"/bus/ethernet\0",
            b"bus/ethernet@100000\0",
            b"/bus/ethernet@100000",
            b"/bus//ethernet@100000\0",
            b"/\0",
            b"",
            b"\xff\0",
        ] {
            assert_eq!(read(path, &props), None, "{path:?}");
        }
        assert_eq!(read(PATH, &[("phy-mode", b"rgmii\0")]), None);
        // An alias outside `/aliases`.
        let blob = Builder::new()
            .begin("")
            .begin("chosen")
            .prop("ethernet0", b"/chosen\0")
            .prop("local-mac-address", &ADDRESS)
            .end()
            .end()
            .finish();
        assert_eq!(address(&blob, "ethernet0"), None);
    }

    #[test]
    fn a_value_that_is_no_address_of_a_station_is_none() {
        for value in [
            &[][..],
            &ADDRESS[..5],
            &[2, 0, 0, 0, 0, 0, 1],
            &[0; 6],
            &[1, 0, 0x5e, 0, 0, 1],
            &[0xff; 6],
        ] {
            assert_eq!(
                read(PATH, &[("local-mac-address", value)]),
                None,
                "{value:?}"
            );
            // `mac-address` stands in for an absent property alone.
            let both: [(&str, &[u8]); 2] = [("local-mac-address", value), ("mac-address", &OTHER)];
            assert_eq!(read(PATH, &both), None);
        }
    }

    /// Every prefix of a tree, with the header telling the length of the prefix
    /// or the whole length, and every change of one byte: an answer or none.
    #[test]
    fn a_cut_or_damaged_tree_is_read_within_its_bytes() {
        let whole = tree(PATH, &[("local-mac-address", &ADDRESS)]);
        for len in 0..whole.len() {
            let mut cut = whole[..len].to_vec();
            assert_eq!(address(&cut, "ethernet0"), None, "{len}");
            if len >= 8 {
                cut[4..8].copy_from_slice(&(len as u32).to_be_bytes());
                assert_eq!(address(&cut, "ethernet0"), None, "{len}");
            }
        }
        for at in 0..whole.len() {
            for byte in [0, 1, 2, 3, 9, 0x7f, 0xff] {
                let mut damaged = whole.clone();
                damaged[at] = byte;
                let _ = address(&damaged, "ethernet0");
            }
        }
        // A zero page, which init gets for a machine with no tree.
        assert_eq!(address(&[0; 4096], "ethernet0"), None);
    }
}
