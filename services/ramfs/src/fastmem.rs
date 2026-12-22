// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The copy of the RAM file service, whose steps are bounded in ticks and move jobs of 2.5 KB. The
//! routine that the compiler runtime brings copies a word in about two instructions and goes to
//! bytes when the source and the destination differ in their alignment. This one aligns the
//! destination to eight bytes, as that routine does, and moves 32 bytes in seven instructions
//! with `ldp` and `stp`; a source may lie at any alignment (all memory the services copy is normal
//! memory). The service binary names it `memcpy` (`main.rs`); the routine is `ramfs_copy`, so
//! that the host tests of this crate run it too.

/// The step of eight bytes of the tail; the break `break-fastmem-step` advances the destination by nine.
#[cfg(all(target_arch = "aarch64", not(feature = "break-fastmem-step")))]
macro_rules! eight {
    () => {
        "str x4, [x3], #8\n"
    };
}
#[cfg(all(target_arch = "aarch64", feature = "break-fastmem-step"))]
macro_rules! eight {
    () => {
        "str x4, [x3], #9\n"
    };
}

#[cfg(target_arch = "aarch64")]
macro_rules! body {
    ($eight:expr) => {
        concat!(
            "mov x3, x0\n",
            "cmp x2, #16\n",
            "b.lo 5f\n",
            "neg x4, x0\n",
            "ands x4, x4, #7\n",
            "b.eq 2f\n",
            "sub x2, x2, x4\n",
            "1:\n",
            "ldrb w5, [x1], #1\n",
            "strb w5, [x3], #1\n",
            "subs x4, x4, #1\n",
            "b.ne 1b\n",
            "2:\n",
            "cmp x2, #32\n",
            "b.lo 4f\n",
            "3:\n",
            "ldp x4, x5, [x1], #16\n",
            "ldp x6, x7, [x1], #16\n",
            "stp x4, x5, [x3], #16\n",
            "stp x6, x7, [x3], #16\n",
            "sub x2, x2, #32\n",
            "cmp x2, #32\n",
            "b.hs 3b\n",
            "4:\n",
            "cmp x2, #16\n",
            "b.lo 5f\n",
            "ldp x4, x5, [x1], #16\n",
            "stp x4, x5, [x3], #16\n",
            "sub x2, x2, #16\n",
            "5:\n",
            "cmp x2, #8\n",
            "b.lo 6f\n",
            "ldr x4, [x1], #8\n",
            $eight,
            "sub x2, x2, #8\n",
            "6:\n",
            "cmp x2, #4\n",
            "b.lo 7f\n",
            "ldr w4, [x1], #4\n",
            "str w4, [x3], #4\n",
            "sub x2, x2, #4\n",
            "7:\n",
            "cbz x2, 9f\n",
            "8:\n",
            "ldrb w4, [x1], #1\n",
            "strb w4, [x3], #1\n",
            "subs x2, x2, #1\n",
            "b.ne 8b\n",
            "9:\n",
            "ret\n",
        )
    };
}

#[cfg(all(target_arch = "aarch64", not(target_vendor = "apple")))]
core::arch::global_asm!(
    ".section .text.ramfs_copy,\"ax\",%progbits",
    ".global ramfs_copy",
    ".type ramfs_copy,%function",
    "ramfs_copy:",
    body!(eight!()),
    ".size ramfs_copy, .-ramfs_copy",
);

#[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
core::arch::global_asm!(
    ".text",
    ".globl _ramfs_copy",
    "_ramfs_copy:",
    body!(eight!()),
);

#[cfg(target_arch = "aarch64")]
unsafe extern "C" {
    /// Copies `count` bytes from `source` to `destination`, which do not overlap, and returns
    /// `destination`.
    pub fn ramfs_copy(destination: *mut u8, source: *const u8, count: usize) -> *mut u8;
}

#[cfg(all(test, target_arch = "aarch64"))]
mod tests {
    use super::ramfs_copy;

    /// Every length to a few hundred bytes, every alignment of the destination and of the source
    /// in eight: the bytes copied are the plain copy and the bytes around them stay as they were.
    #[test]
    fn copies_like_a_plain_copy_and_touches_nothing_around() {
        let source: Vec<u8> = (0..700u32).map(|i| (i * 7 + 3) as u8).collect();
        for length in 0..=300usize {
            for dst_at in 0..9usize {
                for src_at in 0..9usize {
                    let mut target = vec![0xaau8; 64 + 320 + 64];
                    let start = 64 + dst_at;
                    let wanted = source[src_at..src_at + length].to_vec();
                    // SAFETY: both ranges lie inside their buffers and do not overlap.
                    let back = unsafe {
                        ramfs_copy(
                            target.as_mut_ptr().add(start),
                            source.as_ptr().add(src_at),
                            length,
                        )
                    };
                    assert_eq!(back, unsafe { target.as_mut_ptr().add(start) });
                    assert_eq!(
                        &target[start..start + length],
                        &wanted[..],
                        "{length} {dst_at} {src_at}"
                    );
                    assert!(
                        target[..start].iter().all(|&b| b == 0xaa),
                        "before {length} {dst_at}"
                    );
                    assert!(
                        target[start + length..].iter().all(|&b| b == 0xaa),
                        "after {length} {dst_at}"
                    );
                }
            }
        }
    }
}
