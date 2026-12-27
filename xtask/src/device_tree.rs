// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask device-tree`: the path of an Ethernet address from the device tree to a
//! program, under QEMU. Init's table `table-mac` has one client of tests/svc whose record
//! names the alias `ethernet0`; the client prints the address init appended to its arguments.
//! The trees are QEMU's own, written out and given back with `-dtb`, with the alias and its
//! node added: the address from `local-mac-address`, from `mac-address`, none without the
//! alias, and none from a tree above abi::INIT_DEVICE_TREE_MAX, for which init gets a page of
//! zeros.

use crate::qemu;
use kboot::fdt::{Builder, Event, Fdt};
use std::path::Path;
use std::process::Command;

const PROGRAMS: [crate::ImageProgram; 2] = [
    ("init", "init", crate::INIT_STACK_SIZE, &["table-mac"]),
    ("svc", "test-svc", crate::SVC_STACK_SIZE, &[]),
];

/// The addresses the probe writes into its trees, locally administered.
const LOCAL: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const PLAIN: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
const PATH: &[u8] = b"/probe/ethernet@0\0";
/// The bytes added to a tree to take QEMU's copy of it, which doubles the size of the file,
/// above abi::INIT_DEVICE_TREE_MAX.
const PADDING: usize = abi::INIT_DEVICE_TREE_MAX * 3 / 4;

/// `blob` with `/aliases/ethernet0` and the node it names, whose properties are `props`.
/// The nodes of `blob` and their properties stay.
fn with_ethernet(blob: &[u8], props: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let fdt = Fdt::new(blob).map_err(|e| format!("device-tree: QEMU's tree: {e:?}"))?;
    let mut builder = Some(Builder::new());
    let (mut depth, mut aliased) = (0, false);
    fdt.walk(|event| {
        let mut b = builder
            .take()
            .expect("the builder comes back after each event");
        match event {
            Event::BeginNode { name, depth: at } => {
                depth = at;
                b = b.begin(name);
                if at == 2 && name == "aliases" {
                    b = b.prop("ethernet0", PATH);
                    aliased = true;
                }
            }
            Event::Prop { name, value } => b = b.prop(name, value),
            Event::EndNode => {
                if depth == 1 {
                    if !aliased {
                        b = b.begin("aliases").prop("ethernet0", PATH).end();
                    }
                    b = b.begin("probe").begin("ethernet@0");
                    for (name, value) in props {
                        b = b.prop(name, value);
                    }
                    b = b.end().end();
                }
                depth -= 1;
                b = b.end();
            }
        }
        builder = Some(b);
    })
    .map_err(|e| format!("device-tree: QEMU's tree: {e:?}"))?;
    Ok(builder.expect("the walk left the builder").finish())
}

/// QEMU's tree of the machine of the probe, written to `path`.
pub(crate) fn dump(path: &Path) -> Result<Vec<u8>, String> {
    let m = &qemu::VIRT;
    let status = Command::new("qemu-system-aarch64")
        .args([
            "-machine",
            &format!("{},dumpdtb={}", m.machine, path.display()),
        ])
        .args(["-accel", m.accel, "-cpu", m.cpu, "-m", m.memory])
        .args(["-smp", &qemu::cpus().to_string(), "-display", "none"])
        .args(qemu::ENTROPY)
        .args(qemu::NO_NIC)
        .status()
        .map_err(|e| format!("device-tree: qemu: {e}"))?;
    if !status.success() {
        return Err(format!("device-tree: dumpdtb: {status}"));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The line of the client of the probe for `address`.
fn line(address: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = address;
    format!("mac-probe: the address is {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// The name of a case, the tree given with `-dtb` (QEMU's own without it) and the address the
/// client must print.
type Case<'a> = (&'a str, Option<&'a [u8]>, [u8; 6]);

pub fn run() -> Result<(), String> {
    let kernel = crate::probe_kernel(&PROGRAMS)?;
    let image = crate::build_boot_image("boot-mac.img", &PROGRAMS, crate::TEST_PROFILE)?;
    let dir = crate::target_dir().join("device-tree");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let own = dump(&dir.join("virt.dtb"))?;
    let local = with_ethernet(
        &own,
        &[("local-mac-address", &LOCAL), ("mac-address", &PLAIN)],
    )?;
    let plain = with_ethernet(&own, &[("mac-address", &PLAIN)])?;
    let mut large = local.clone();
    large.resize(local.len() + PADDING, 0);
    let total = large.len() as u32;
    large[4..8].copy_from_slice(&total.to_be_bytes());
    let cases: [Case; 4] = [
        ("local-mac-address", Some(&local), LOCAL),
        ("mac-address", Some(&plain), PLAIN),
        ("no alias", None, [0; 6]),
        ("a tree above 1 MiB", Some(&large), [0; 6]),
    ];
    for (what, tree, address) in cases {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        if let Some(tree) = tree {
            let path = dir.join("case.dtb");
            std::fs::write(&path, tree).map_err(|e| format!("{}: {e}", path.display()))?;
            cmd.arg("-dtb").arg(&path);
        }
        let want = line(address);
        let o = crate::run_until(cmd, crate::BOOT_TIMEOUT, Some(&want), &kernel.elf)?;
        let said = if address == [0; 6] {
            "init: mac: no Ethernet address in the device tree"
        } else {
            "init: mac: Ethernet address from the device tree"
        };
        qemu::expect_line(&o, said)
            .and_then(|()| qemu::expect_line(&o, &want))
            .map_err(|e| format!("device-tree, {what}: {e}"))?;
        println!("device-tree: {what}: {want}");
    }
    Ok(())
}
