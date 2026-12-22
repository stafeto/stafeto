// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `memcpy` of the RAM file service, whose steps are bounded in ticks and move jobs of 2.5 KB. The
//! routine that the compiler runtime brings copies a word in
//! about two instructions and goes to bytes when the source and the destination differ in their
//! alignment. This one aligns the destination to eight bytes, as that routine does, and moves
//! 32 bytes in seven instructions with `ldp` and `stp`; a source may lie at any alignment (all
//! memory the services copy is normal memory).

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
core::arch::global_asm!(
    ".section .text.memcpy,\"ax\",%progbits",
    ".global memcpy",
    ".type memcpy,%function",
    "memcpy:",
    "mov x3, x0",
    // Fewer than 16 bytes: the tail routine.
    "cmp x2, #16",
    "b.lo 5f",
    // Bytes until the destination is aligned to eight.
    "neg x4, x0",
    "ands x4, x4, #7",
    "b.eq 2f",
    "sub x2, x2, x4",
    "1:",
    "ldrb w5, [x1], #1",
    "strb w5, [x3], #1",
    "subs x4, x4, #1",
    "b.ne 1b",
    "2:",
    "cmp x2, #32",
    "b.lo 4f",
    "3:",
    "ldp x4, x5, [x1], #16",
    "ldp x6, x7, [x1], #16",
    "stp x4, x5, [x3], #16",
    "stp x6, x7, [x3], #16",
    "sub x2, x2, #32",
    "cmp x2, #32",
    "b.hs 3b",
    "4:",
    "cmp x2, #16",
    "b.lo 5f",
    "ldp x4, x5, [x1], #16",
    "stp x4, x5, [x3], #16",
    "sub x2, x2, #16",
    "5:",
    "cmp x2, #8",
    "b.lo 6f",
    "ldr x4, [x1], #8",
    "str x4, [x3], #8",
    "sub x2, x2, #8",
    "6:",
    "cmp x2, #4",
    "b.lo 7f",
    "ldr w4, [x1], #4",
    "str w4, [x3], #4",
    "sub x2, x2, #4",
    "7:",
    "cbz x2, 9f",
    "8:",
    "ldrb w4, [x1], #1",
    "strb w4, [x3], #1",
    "subs x2, x2, #1",
    "b.ne 8b",
    "9:",
    "ret",
    ".size memcpy, .-memcpy",
);
