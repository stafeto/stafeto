// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

#![no_std]
#![no_main]

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

/// The main stack of the program: the pages of its piece, those with frames, the touches of its
/// pages that entered the kernel and the address of its lowest page, in `out[0..4]`; 0 when the
/// map holds no such piece.
///
/// # Safety
/// `out` has room for four words.
#[unsafe(no_mangle)]
unsafe extern "C" fn stafeto_probe_main_stack(out: *mut u64) -> core::ffi::c_int {
    let top = rt::abi::INIT_STACK_TOP as usize;
    let found = posix_abi::allocation::regions(|map| {
        let piece = map.find(top - 1).map(|index| map.piece(index))?;
        let object = map.object(piece.object());
        let present = rt::sys::memory_info(&object.handle).ok()?.pages;
        let touches = rt::sys::memory_faults(&object.handle).unwrap_or(0);
        Some([piece.pages() as u64, present, touches, piece.address as u64])
    });
    let Some(words) = found else {
        return 0;
    };
    // SAFETY: the caller's promise.
    unsafe { out.copy_from_nonoverlapping(words.as_ptr(), 4) };
    1
}
