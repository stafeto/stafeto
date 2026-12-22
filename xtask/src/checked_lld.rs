// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! LLD can miss an A53 sequence when a vector load writes the register
//! number of the ADRP in a different bank. Move code by relinking; the
//! independent check sees each final layout, including any new hazards.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn pad(path: &Path, bytes: usize) -> Result<(), String> {
    let mut clang = Command::new(crate::abi_fingerprint::clang())
        .args([
            "--target=aarch64-none-elf",
            "-x",
            "assembler",
            "-c",
            "-",
            "-o",
        ])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("assemble 843419 pad: {e}"))?;
    // SHF_GNU_RETAIN keeps the unnamed NOPs through --gc-sections.
    let written = write!(
        clang.stdin.take().unwrap(),
        ".section .text.a53_pad,\"axR\",@progbits\n.rept {}\nnop\n.endr\n",
        bytes / 4
    );
    let status = clang.wait().map_err(|e| e.to_string())?;
    written.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("assemble 843419 pad: {status}"));
    }
    Ok(())
}

pub fn link(lld: &Path, args: &[String], elf: &Path) -> Result<Output, String> {
    let args = match args {
        [flag, flavor, rest @ ..] if flag == "-flavor" && flavor == "gnu" => rest,
        _ => args,
    };
    for bytes in (0..=64).step_by(8) {
        let mut cmd = Command::new(lld);
        if lld.file_stem().is_some_and(|s| s == "rust-lld") {
            cmd.args(["-flavor", "gnu"]);
        }
        let object = elf.with_extension(format!("{}.a53.o", crate::unique_id()));
        if bytes != 0 {
            pad(&object, bytes)?;
            cmd.arg(&object);
        }
        let output = cmd.args(args).output();
        if bytes != 0 {
            std::fs::remove_file(&object).map_err(|e| e.to_string())?;
        }
        let output = output.map_err(|e| format!("run {}: {e}", lld.display()))?;
        if !output.status.success() {
            return Ok(output);
        }
        match crate::disasm::report_843419(elf)? {
            None => {
                println!("{}: 843419 pad {bytes} bytes", elf.display());
                return Ok(output);
            }
            Some(_) if bytes < 64 => continue,
            Some(e) => return Err(format!("{e} after 8 retries")),
        }
    }
    unreachable!()
}

pub fn run(args: &[String]) -> Result<(), String> {
    let (lld, args) = args.split_first().ok_or("checked-lld needs a linker")?;
    let elf = args.windows(2).find(|w| w[0] == "-o").ok_or("missing -o")?;
    let output = link(Path::new(lld), args, Path::new(&elf[1]))?;
    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("linker exited {}", output.status))
    }
}
