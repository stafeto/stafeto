// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use kboot::fdt::Builder;
use textscreen::handoff::{Handoff, Refusal};
use textscreen::{Format, Layout};

use super::{find, report, window_len};

/// The buffer of a board of 1 GiB at 1920x1080 in 32 bits: the memory ends where it starts.
const BASE: u64 = 0x3f40_0000;
const PICTURE: u64 = 1920 * 1080 * 4;

/// The values of one node; `None` leaves the property out.
#[derive(Clone)]
struct Node {
    reg: Option<Vec<u8>>,
    width: Option<Vec<u8>>,
    height: Option<Vec<u8>>,
    stride: Option<Vec<u8>>,
    format: Option<Vec<u8>>,
    status: Option<Vec<u8>>,
}

fn word(value: u32) -> Option<Vec<u8>> {
    Some(value.to_be_bytes().to_vec())
}

/// `reg` of two address cells and one size cell, as the root of the tree has them.
fn reg(base: u64, size: u64) -> Option<Vec<u8>> {
    let mut out = base.to_be_bytes().to_vec();
    out.extend((size as u32).to_be_bytes());
    Some(out)
}

fn good() -> Node {
    Node {
        reg: reg(BASE, PICTURE),
        width: word(1920),
        height: word(1080),
        stride: word(7680),
        format: Some(b"a8r8g8b8\0".to_vec()),
        status: None,
    }
}

fn tree(nodes: &[Node]) -> Vec<u8> {
    let mut b = Builder::new()
        .begin("")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[1])
        .prop("serial-number", b"10000000abcdef01\0")
        .begin("aliases")
        .prop("display0", b"/soc/hdmi@7ef00700\0")
        .end()
        .begin("memory@0")
        .cells(
            "reg",
            &[0, 0, 0x8_0000, 0, 0x8_0000, BASE as u32 - 0x8_0000],
        )
        .end()
        .begin("soc@107c000000")
        .begin("fb")
        .prop("compatible", b"brcm,bcm2708-fb\0brcm,other\0")
        .prop("status", b"disabled\0")
        .end()
        .begin("ethernet@100000")
        .prop("local-mac-address", &[0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        .end()
        .end()
        .begin("chosen")
        .prop(
            "bootargs",
            b"stafeto.ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsecret\0",
        )
        .prop("rng-seed", &[0x5e; 32]);
    for (i, node) in nodes.iter().enumerate() {
        b = b.begin(&format!("framebuffer@{i}"));
        for (name, value) in [
            ("reg", &node.reg),
            ("width", &node.width),
            ("height", &node.height),
            ("stride", &node.stride),
            ("format", &node.format),
            ("status", &node.status),
        ] {
            if let Some(value) = value {
                b = b.prop(name, value);
            }
        }
        b = b.end();
    }
    b.end().end().finish()
}

const DEVICES: [(u64, u64); 1] = [(0x10_7d00_1000, 0x1000)];

fn found(node: Node) -> Handoff {
    find(&tree(&[node]), DEVICES.into_iter())
}

fn refused(node: Node, why: Refusal) {
    assert_eq!(found(node), Handoff::None(why));
}

fn buffer(base: u64, width: u32, height: u32, stride: u32, format: Format) -> Handoff {
    Handoff::Buffer {
        base,
        layout: Layout::new(width, height, stride, format).unwrap(),
    }
}

#[test]
fn a_node_that_passes_gives_its_buffer() {
    assert_eq!(
        found(good()),
        buffer(BASE, 1920, 1080, 7680, Format::A8r8g8b8)
    );
    let mut node = good();
    node.status = Some(b"okay\0".to_vec());
    node.stride = word(3968);
    node.format = Some(b"r5g6b5\0".to_vec());
    node.reg = reg(BASE, 3968 * 1080);
    assert_eq!(found(node), buffer(BASE, 1920, 1080, 3968, Format::R5g6b5));
    let Handoff::Buffer { layout, .. } = found(good()) else {
        panic!("no buffer");
    };
    assert_eq!(window_len(&layout), 0x7e9000);
}

#[test]
fn a_tree_without_the_node_gives_none() {
    assert_eq!(
        find(&tree(&[]), DEVICES.into_iter()),
        Handoff::None(Refusal::Absent)
    );
    for broken in [&[][..], &[0; 4096], b"not a tree"] {
        assert_eq!(
            find(broken, DEVICES.into_iter()),
            Handoff::None(Refusal::Tree)
        );
    }
}

#[test]
fn a_broken_node_is_refused() {
    let with = |change: fn(&mut Node)| {
        let mut node = good();
        change(&mut node);
        node
    };
    refused(
        with(|n| n.status = Some(b"disabled\0".to_vec())),
        Refusal::Disabled,
    );
    refused(
        with(|n| n.status = Some(b"okay".to_vec())),
        Refusal::Disabled,
    );
    refused(with(|n| n.width = None), Refusal::Property);
    refused(with(|n| n.height = Some(vec![0, 0, 4])), Refusal::Property);
    refused(with(|n| n.stride = None), Refusal::Property);
    refused(with(|n| n.format = None), Refusal::Property);
    refused(
        with(|n| n.format = Some(b"a8r8g8b8".to_vec())),
        Refusal::Property,
    );
    refused(
        with(|n| n.format = Some(b"r8g8b8\0".to_vec())),
        Refusal::Format,
    );
    refused(with(|n| n.width = word(63)), Refusal::Shape);
    refused(with(|n| n.height = word(4097)), Refusal::Shape);
    refused(with(|n| n.stride = word(7676)), Refusal::Shape);
    refused(with(|n| n.stride = word(u32::MAX - 3)), Refusal::Shape);
    refused(with(|n| n.reg = None), Refusal::Size);
    refused(with(|n| n.reg = Some(vec![0; 11])), Refusal::Size);
    refused(with(|n| n.reg = reg(BASE, PICTURE - 1)), Refusal::Size);
    refused(with(|n| n.reg = reg(BASE + 8, PICTURE)), Refusal::Address);
    refused(
        with(|n| n.reg = reg(u64::MAX - 0xfff, PICTURE)),
        Refusal::Address,
    );
}

#[test]
fn a_range_in_memory_is_refused() {
    let at = |base| {
        let mut node = good();
        node.reg = reg(base, PICTURE);
        found(node)
    };
    let inside = Handoff::None(Refusal::InMemory);
    assert_eq!(at(0x1000_0000), inside);
    // The last page of memory, and the first.
    assert_eq!(at(BASE - 0x1000), inside);
    assert_eq!(at(0x8_0000 - 0x1000), inside);
    assert_eq!(at(BASE), found(good()));
    // A tree that names no memory tells nothing about what is clear of it.
    let blob = Builder::new()
        .begin("")
        .begin("chosen")
        .begin("framebuffer@0")
        .cells("reg", &[0, BASE as u32, PICTURE as u32])
        .cells("width", &[1920])
        .cells("height", &[1080])
        .cells("stride", &[7680])
        .prop("format", b"a8r8g8b8\0")
        .end()
        .end()
        .end()
        .finish();
    assert_eq!(find(&blob, DEVICES.into_iter()), inside);
}

#[test]
fn a_range_in_a_device_of_the_table_is_refused() {
    let device = Handoff::None(Refusal::InDevice);
    let tree = tree(&[good()]);
    for taken in [
        (BASE, 0x1000),
        (BASE - 0x1000, 0x2000),
        (BASE + 0x7e_8000, 0x1000),
    ] {
        assert_eq!(find(&tree, [taken].into_iter()), device, "{taken:x?}");
    }
    for clear in [(BASE - 0x1000, 0x1000), (BASE + 0x7e_9000, 0x1000), (0, 0)] {
        assert_eq!(
            find(&tree, [clear].into_iter()),
            found(good()),
            "{clear:x?}"
        );
    }
}

#[test]
fn of_two_nodes_the_first_that_passes_is_taken() {
    let mut bad = good();
    bad.format = Some(b"bad\0".to_vec());
    let mut second = good();
    second.reg = reg(BASE + 0x100_0000, PICTURE);
    let two = |nodes: &[Node]| find(&tree(nodes), DEVICES.into_iter());
    assert_eq!(
        two(&[bad.clone(), second.clone()]),
        buffer(BASE + 0x100_0000, 1920, 1080, 7680, Format::A8r8g8b8)
    );
    assert_eq!(two(&[good(), second]), found(good()));
    // With none that passes, the first one's cause.
    let mut small = good();
    small.reg = reg(BASE, 4);
    assert_eq!(two(&[bad, small]), Handoff::None(Refusal::Format));
}

#[test]
fn random_and_damaged_trees_never_panic() {
    let whole = tree(&[good(), good()]);
    for len in 0..whole.len() {
        let mut cut = whole[..len].to_vec();
        if len >= 8 {
            cut[4..8].copy_from_slice(&(len as u32).to_be_bytes());
        }
        let _ = find(&cut, DEVICES.into_iter());
        report(&cut, &mut |_| {});
    }
    for at in 0..whole.len() {
        for byte in [0, 1, 2, 3, 9, 0x7f, 0xff] {
            let mut damaged = whole.clone();
            damaged[at] = byte;
            let _ = find(&damaged, DEVICES.into_iter());
            report(&damaged, &mut |_| {});
        }
    }
}

fn lines(tree: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    report(tree, &mut |line| out.push(line.to_string()));
    out
}

#[test]
fn the_report_prints_the_facts_of_the_design() {
    assert_eq!(
        lines(&tree(&[good()])),
        [
            "fb-probe: framebuffer nodes: 1",
            "fb-probe: node framebuffer@0: width 1920 height 1080 stride 7680 format a8r8g8b8 status -",
            "fb-probe:   reg 0x3f400000 size 0x7e9000",
            "fb-probe: soc fb: present, status disabled compatible brcm,bcm2708-fb,brcm,other",
            "fb-probe: aliases: display0 yes fb no",
            "fb-probe: memory 0x0 size 0x80000",
            "fb-probe: memory 0x80000 size 0x3f380000",
        ]
    );
}

/// The tree holds the command line with the key of SSH, the serial number, the address of the
/// network and the seeds: a report that goes to a serial line prints none of them.
#[test]
fn the_report_holds_no_command_line_serial_number_address_or_key() {
    let tree = tree(&[good()]);
    let all = lines(&tree).join("\n");
    for secret in [
        "bootargs",
        "ssh",
        "AAAA",
        "secret",
        "serial",
        "10000000abcdef01",
        "mac",
        "02:11",
        "1122",
        "seed",
        "^^^^",
    ] {
        assert!(!all.contains(secret), "the report holds {secret:?}:\n{all}");
    }
}

#[test]
fn a_string_of_the_tree_is_printed_safely() {
    let mut node = good();
    node.format = Some(b"a\x1b[2J\r\nb\0".to_vec());
    node.status = Some(vec![b'x'; 500]);
    let all = lines(&tree(&[node]));
    assert!(all[1].contains("format a?[2J??b status "), "{}", all[1]);
    assert!(all[1].len() < 200);
}

/// A tree of the node `good` with `entries` in `/reserved-memory`, each of its own cells 1 and 1.
fn with_reserved(entries: &[(u32, u32)]) -> Vec<u8> {
    let mut b = Builder::new()
        .begin("")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[1])
        .begin("memory@0")
        .cells("reg", &[0, 0, BASE as u32])
        .end()
        .begin("reserved-memory")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .begin("cma")
        .cells("size", &[0x400_0000])
        .end();
    for (i, &(base, len)) in entries.iter().enumerate() {
        b = b
            .begin(&format!("nvram@{i}"))
            .cells("reg", &[base, len])
            .end();
    }
    b.end()
        .begin("chosen")
        .begin("framebuffer@0")
        .cells("reg", &[0, BASE as u32, PICTURE as u32])
        .cells("width", &[1920])
        .cells("height", &[1080])
        .cells("stride", &[7680])
        .prop("format", b"a8r8g8b8\0")
        .end()
        .end()
        .end()
        .finish()
}

/// `tree` with `entries` in its block of reservations.
fn memreserve(tree: &[u8], entries: &[(u64, u64)]) -> Vec<u8> {
    let at = u32::from_be_bytes(tree[16..20].try_into().unwrap()) as usize;
    let mut block = Vec::new();
    for &(base, len) in entries {
        block.extend(base.to_be_bytes());
        block.extend(len.to_be_bytes());
    }
    let mut out = tree.to_vec();
    out.splice(at..at, block.iter().copied());
    // The blocks behind move: the offsets of the structure and the strings, and the size.
    for field in [4, 8, 12] {
        let value = u32::from_be_bytes(out[field..field + 4].try_into().unwrap());
        out[field..field + 4].copy_from_slice(&(value + block.len() as u32).to_be_bytes());
    }
    out
}

#[test]
fn a_range_the_firmware_keeps_is_refused() {
    let kept = Handoff::None(Refusal::Reserved);
    let clear = found(good());
    let end = BASE as u32 + 0x7e_9000;
    let reserved = |entries: &[(u32, u32)]| find(&with_reserved(entries), DEVICES.into_iter());
    assert_eq!(reserved(&[]), clear);
    assert_eq!(
        reserved(&[(end, 0x1000), (BASE as u32 - 0x1000, 0x1000)]),
        clear
    );
    for entry in [(BASE as u32, 4), (end - 4, 4), (BASE as u32 - 0x10, 0x20)] {
        assert_eq!(reserved(&[(0, 0x1000), entry]), kept, "{entry:x?}");
    }
    // More entries than the walk keeps: nothing lies clear of them.
    assert_eq!(reserved(&[(0x100_0000, 4); 17]), kept);
    let block =
        |entries: &[(u64, u64)]| find(&memreserve(&tree(&[good()]), entries), DEVICES.into_iter());
    assert_eq!(
        block(&[(u64::from(end), 0x1000), (0x3fc0_0000, 0x40_0000)]),
        clear
    );
    assert_eq!(block(&[(0, 0x1000), (u64::from(end) - 0x1000, 1)]), kept);
    let lines = lines(&memreserve(
        &with_reserved(&[(0x3fd1_9ac0, 0x40)]),
        &[(0x3fc0_0000, 0x40_0000)],
    ));
    assert!(lines.contains(&"fb-probe: memreserve 0x3fc00000 size 0x400000".into()));
    assert!(
        lines.contains(&"fb-probe: reserved nvram@0 0x3fd19ac0 size 0x40".into()),
        "{lines:?}"
    );
}

#[test]
fn a_range_above_4_gib_is_refused() {
    refused(
        {
            let mut node = good();
            node.reg = reg(0x10_7d20_0000, PICTURE);
            node
        },
        Refusal::Address,
    );
    let mut node = good();
    node.reg = reg((1 << 32) - 0x7e_9000, PICTURE);
    assert!(matches!(found(node.clone()), Handoff::Buffer { .. }));
    node.reg = reg((1 << 32) - 0x7e_8000, PICTURE);
    refused(node, Refusal::Address);
}
