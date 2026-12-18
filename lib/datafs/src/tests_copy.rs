// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The copy of the target (`csrc/copy.c`, named `memcpy` for littlefs and the glue) over every
//! length up to 300 bytes and every alignment of the source and the destination: the bytes it
//! copies are the source's and the bytes around the destination stay.

use std::ffi::c_void;
use std::vec;

unsafe extern "C" {
    fn datafs_memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
}

#[test]
fn the_copy_of_the_target_is_exact_at_every_length_and_alignment() {
    let src: Vec<u8> = (0..400u32).map(|i| (i * 7 + 3) as u8).collect();
    for from in 0..9 {
        for to in 0..9 {
            for n in 0..300 {
                let mut dest = vec![0xEEu8; 400];
                // SAFETY: both ranges lie inside their vectors.
                let end = unsafe {
                    datafs_memcpy(
                        dest.as_mut_ptr().add(to).cast(),
                        src.as_ptr().add(from).cast(),
                        n,
                    )
                };
                assert_eq!(end, unsafe { dest.as_mut_ptr().add(to) }.cast());
                assert_eq!(
                    &dest[to..to + n],
                    &src[from..from + n],
                    "from {from} to {to} n {n}"
                );
                assert!(dest[..to].iter().all(|b| *b == 0xEE), "before the copy");
                assert!(dest[to + n..].iter().all(|b| *b == 0xEE), "past the copy");
            }
        }
    }
}
