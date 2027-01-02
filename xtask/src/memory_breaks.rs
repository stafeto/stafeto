// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The deliberate breaks of cleaned memory (abi::MEM_CLEANED) and of the pin holder
//! (stafeto#1900, #1901), the part of `cargo xtask llq-kernel` after the breaks of `dma_pin`.

use super::*;

/// The features of each break (`Variant::TestMemory`), the stem of its kernel and the kernel
/// test that catches it.
pub(crate) const BREAKS: [(&str, &str, &str); 9] = [
    (
        "ktest,break-cleaned-info",
        "stafeto-ktest-cleaned-info",
        "object_info_tells_cleaned_memory",
    ),
    (
        "ktest,break-cleaned-no-call",
        "stafeto-ktest-cleaned-no-call",
        "every_cleaned_page_is_passed_to_the_cleaning",
    ),
    (
        "ktest,break-cleaned-order",
        "stafeto-ktest-cleaned-order",
        "every_cleaned_page_is_passed_to_the_cleaning",
    ),
    (
        "ktest,break-cleaned-exec",
        "stafeto-ktest-cleaned-exec",
        "cleaned_memory_has_no_right_to_run",
    ),
    (
        "ktest,break-cleaned-portion",
        "stafeto-ktest-cleaned-portion",
        "cleaned_create_goes_one_page_a_portion",
    ),
    (
        "ktest,break-pin-holder-its",
        "stafeto-ktest-pin-holder-its",
        "pin_holder_needs_no_its",
    ),
    (
        "ktest,break-pin-holder-any",
        "stafeto-ktest-pin-holder-any",
        "pin_holder_takes_cleaned_memory_alone",
    ),
    (
        "ktest,break-pin-holder-unmap",
        "stafeto-ktest-pin-holder-unmap",
        "pin_holders_go_without_the_its",
    ),
    (
        "ktest,break-unpin-level",
        "stafeto-ktest-unpin-level",
        "a_pinned_object_goes_at_its_payers_level",
    ),
];

/// The break that needs an ITS for a pin holder: a machine with no ITS catches it.
const NEEDS_NO_ITS: &str = "ktest,break-pin-holder-its";

/// Each break of `BREAKS` fails the kernel tests in its test, and the kernel without `dc civac`
/// fails the check of the disassembly.
pub(crate) fn run() -> Result<(), String> {
    for (i, (features, _, test)) in (0..).zip(BREAKS) {
        let machine = if features == NEEDS_NO_ITS {
            &qemu::VIRT
        } else {
            &qemu::VIRT_ITS
        };
        match kernel_tests(machine, Variant::TestMemory(i)) {
            Err(why) if why.contains(test) => {
                println!("llq-kernel: the break is caught by {test}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
        }
    }
    let broken = build(Variant::CleanedNoClean)?;
    match disasm::cleaning(&broken.elf, &llvm_tool("llvm-objdump")?) {
        Err(why) if why.contains("no dc civac") => {
            println!("llq-kernel: the break is caught by the disassembly check");
            Ok(())
        }
        Err(why) => Err(format!("the break failed another way: {why}")),
        Ok(()) => Err("the break passed the check of the disassembly".into()),
    }
}
