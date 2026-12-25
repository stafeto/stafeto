// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Where an AArch64 instruction goes, for a step made of breakpoints. A branch
//! with a condition gets both of its ends, so the flags are never read. An
//! exclusive load is passed with its whole sequence, since a breakpoint inside
//! it would take the monitor away on every pass.

/// The instruction a breakpoint is made of, `brk #0`.
pub const BRK: u32 = 0xD420_0000;

/// The most addresses one step stops at.
pub const NEXT_MAX: usize = 4;

/// The most instructions between an exclusive load and its store.
const EXCLUSIVE_MAX: u64 = 16;

/// Where control can be after the instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Next {
    addr: [u64; NEXT_MAX],
    len: usize,
}

impl Next {
    pub(crate) fn one(addr: u64) -> Self {
        let mut next = Self::default();
        next.add(addr);
        next
    }

    pub fn as_slice(&self) -> &[u64] {
        self.addr.get(..self.len).unwrap_or_default()
    }

    /// Adds an address once. False when the list is full.
    fn add(&mut self, addr: u64) -> bool {
        if self.as_slice().contains(&addr) {
            return true;
        }
        let Some(slot) = self.addr.get_mut(self.len) else {
            return false;
        };
        *slot = addr;
        self.len += 1;
        true
    }
}

/// The field `bits` wide at `low`, as a signed count of instructions, in bytes.
fn offset(insn: u32, low: u32, bits: u32) -> u64 {
    let field = i64::from(insn >> low) << (64 - bits) >> (64 - bits);
    (field << 2) as u64
}

/// The target of a branch by an offset, and whether it can also go on.
fn direct(pc: u64, insn: u32) -> Option<(u64, bool)> {
    let (bits, low, goes_on) = if insn & 0x7C00_0000 == 0x1400_0000 {
        (26, 0, false) // B, BL
    } else if insn & 0xFF00_0000 == 0x5400_0000 || insn & 0x7E00_0000 == 0x3400_0000 {
        (19, 5, true) // B.cond, BC.cond, CBZ, CBNZ
    } else if insn & 0x7E00_0000 == 0x3600_0000 {
        (14, 5, true) // TBZ, TBNZ
    } else {
        return None;
    };
    Some((pc.wrapping_add(offset(insn, low, bits)), goes_on))
}

/// The target of a branch through a register.
fn indirect(insn: u32, x: &[u64; 31]) -> Option<u64> {
    let register = |n: u32| x.get(n as usize).copied().unwrap_or(0);
    // A user address has its top 16 bits clear: a signature sits there.
    let strip = |a: u64| a & 0x0000_FFFF_FFFF_FFFF;
    let rn = insn >> 5 & 31;
    match insn & 0xFFFF_FC1F {
        0xD61F_0000 | 0xD63F_0000 | 0xD65F_0000 => return Some(register(rn)), // BR, BLR, RET
        0xD61F_081F | 0xD61F_0C1F | 0xD63F_081F | 0xD63F_0C1F => {
            return Some(strip(register(rn))); // BRAAZ, BRABZ, BLRAAZ, BLRABZ
        }
        _ => {}
    }
    match insn & 0xFFFF_FC00 {
        0xD71F_0800 | 0xD71F_0C00 | 0xD73F_0800 | 0xD73F_0C00 => Some(strip(register(rn))),
        _ if insn == 0xD65F_0BFF || insn == 0xD65F_0FFF => Some(strip(register(30))), // RETAA, RETAB
        _ => None,
    }
}

/// An exclusive load or store: `load` picks which. CASP shares the space and
/// has bit 31 clear where a pair of exclusives has it set.
fn exclusive(insn: u32, load: bool) -> bool {
    let want = if load { 0x0840_0000 } else { 0x0800_0000 };
    insn & 0x3FC0_0000 == want && (insn & 1 << 21 == 0 || insn & 1 << 31 != 0)
}

/// The ends of an exclusive sequence that begins at `pc`: behind the store, and
/// every branch that leaves before it. None when there is no store in reach or
/// the sequence is of a shape that has no such list.
fn sequence(pc: u64, x: &[u64; 31], fetch: &mut dyn FnMut(u64) -> Option<u32>) -> Option<Next> {
    let store = (1..=EXCLUSIVE_MAX)
        .map(|i| pc.wrapping_add(4 * i))
        .find(|&a| fetch(a).is_some_and(|insn| exclusive(insn, false)))?;
    let mut ends = Next::default();
    ends.add(store.wrapping_add(4));
    let mut at = pc.wrapping_add(4);
    while at != store {
        let insn = fetch(at)?;
        if indirect(insn, x).is_some() {
            return None;
        }
        if let Some((target, _)) = direct(at, insn) {
            let inside = target.wrapping_sub(pc) <= store.wrapping_sub(pc);
            if !inside && !ends.add(target) {
                return None;
            }
        }
        at = at.wrapping_add(4);
    }
    Some(ends)
}

/// The addresses control can reach from the instruction at `pc`, or None when
/// the instruction cannot be read. A supervisor call goes on at `pc + 4`; the
/// two calls that do otherwise are the target's to answer ([`is_svc`]).
pub fn next(pc: u64, x: &[u64; 31], fetch: &mut dyn FnMut(u64) -> Option<u32>) -> Option<Next> {
    let insn = fetch(pc)?;
    if exclusive(insn, true)
        && let Some(ends) = sequence(pc, x, fetch)
    {
        return Some(ends);
    }
    let mut next = Next::default();
    if let Some(target) = indirect(insn, x) {
        next.add(target);
    } else if let Some((target, goes_on)) = direct(pc, insn) {
        next.add(target);
        if goes_on {
            next.add(pc.wrapping_add(4));
        }
    } else {
        next.add(pc.wrapping_add(4));
    }
    Some(next)
}

pub fn is_svc(insn: u32) -> bool {
    insn & 0xFFE0_001F == 0xD400_0001
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: u64 = 0x1000;
    const NOP: u32 = 0xD503201F;

    fn after(code: &[u32], x: &[u64; 31]) -> Vec<u64> {
        let mut fetch = |a: u64| {
            let i = a.checked_sub(PC)? / 4;
            code.get(i as usize).copied()
        };
        let mut v = next(PC, x, &mut fetch).unwrap().as_slice().to_vec();
        v.sort();
        v
    }

    fn one(insn: u32) -> Vec<u64> {
        let mut x = [0; 31];
        x[0] = 0x2000;
        x[17] = 0x3000;
        x[30] = 0x4000;
        after(&[insn], &x)
    }

    #[test]
    fn an_instruction_that_does_not_branch_goes_on() {
        assert_eq!(one(NOP), [PC + 4]);
        // svc #0, brk #0, ldr x0, [x1], str x0, [x1]
        for insn in [0xD4000001, 0xD4200000, 0xF9400020, 0xF9000020] {
            assert_eq!(one(insn), [PC + 4]);
        }
    }

    #[test]
    fn direct_branches() {
        assert_eq!(one(0x14000002), [PC + 8]); // b .+8
        assert_eq!(one(0x17FFFFFF), [PC - 4]); // b .-4
        assert_eq!(one(0x94000002), [PC + 8]); // bl .+8
    }

    #[test]
    fn conditional_branches_stop_at_both_ends() {
        assert_eq!(one(0x54000041), [PC + 4, PC + 8]); // b.ne .+8
        assert_eq!(one(0x54FFFFE0), [PC - 4, PC + 4]); // b.eq .-4
        assert_eq!(one(0xB4000040), [PC + 4, PC + 8]); // cbz x0, .+8
        assert_eq!(one(0x35000040), [PC + 4, PC + 8]); // cbnz w0, .+8
        assert_eq!(one(0x36000040), [PC + 4, PC + 8]); // tbz w0, #0, .+8
        assert_eq!(one(0xB7F80040), [PC + 4, PC + 8]); // tbnz x0, #63, .+8
        // A branch to the next instruction stops once.
        assert_eq!(one(0x54000021), [PC + 4]);
    }

    #[test]
    fn branches_through_a_register() {
        assert_eq!(one(0xD61F0000), [0x2000]); // br x0
        assert_eq!(one(0xD63F0220), [0x3000]); // blr x17
        assert_eq!(one(0xD65F03C0), [0x4000]); // ret
        assert_eq!(one(0xD61F03E0), [0]); // br xzr
    }

    #[test]
    fn signed_addresses_lose_the_signature() {
        let mut x = [0; 31];
        x[0] = 0x2b1a_0000_0000_2000;
        x[30] = 0x007f_0000_0000_4000;
        for insn in [
            0xD61F081Fu32, // braaz x0
            0xD61F0C1F,    // brabz x0
            0xD63F081F,    // blraaz x0
            0xD71F0801,    // braa x0, x1
            0xD73F0C01,    // blrab x0, x1
        ] {
            assert_eq!(after(&[insn], &x), [0x2000], "{insn:#x}");
        }
        assert_eq!(after(&[0xD65F0BFF], &x), [0x4000]); // retaa
        assert_eq!(after(&[0xD65F0FFF], &x), [0x4000]); // retab
    }

    #[test]
    fn an_exclusive_sequence_is_passed_whole() {
        let x = [0; 31];
        // 1: ldaxr w1, [x0]; cmp w1, #0; b.ne 2f; stxr w2, w3, [x0]; cbnz w2, 1b; 2:
        let code = [
            0x885FFC01, 0x7100003F, 0x54000081, 0x88027C03, 0x35FFFF82, NOP,
        ];
        assert_eq!(after(&code, &x), [PC + 16, PC + 24]);
        // ldxp x1, x2, [x0]; stlxp w3, x1, x2, [x0]
        assert_eq!(after(&[0xC87F0801, 0xC8238801, NOP], &x), [PC + 8]);
    }

    #[test]
    fn an_exclusive_load_with_no_store_is_one_step() {
        let x = [0; 31];
        let mut code = [NOP; 40];
        code[0] = 0x885FFC01;
        assert_eq!(after(&code, &x), [PC + 4]);
    }

    #[test]
    fn atomics_that_are_one_instruction_are_one_step() {
        // casp x0, x1, x2, x3, [x4]; cas x0, x1, [x2]; ldar x0, [x1]
        for insn in [0x48207C82, 0xC8A07C41, 0xC8DFFC20] {
            assert_eq!(one(insn), [PC + 4], "{insn:#x}");
        }
    }

    #[test]
    fn a_pc_that_cannot_be_read_has_no_next() {
        let x = [0; 31];
        assert_eq!(next(PC, &x, &mut |_| None), None);
    }

    #[test]
    fn supervisor_calls_are_told_apart() {
        assert!(is_svc(0xD4000001));
        assert!(is_svc(0xD4000001 | 0x123 << 5));
        assert!(!is_svc(0xD4200000)); // brk
        assert!(!is_svc(0xD4000002)); // hvc
    }
}
