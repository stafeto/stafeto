// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The parsing code of the pinned relibc that reads text and datagrams from outside, built on the
//! host for the fuzz targets. The files `dns/*.rs`, `lookup_items.rs` and `resolv_items.rs` are
//! copies of relibc source (the header of each names the file and the commit; `check-pin.py`
//! fails when one differs from the pin). Around them stand the few names the copies use from the
//! rest of relibc: the shims below and in `lookup.rs`, which give `/etc/hosts` the bytes the
//! fuzzer set.

#![allow(dead_code, non_camel_case_types)]

extern crate alloc;

pub mod dns;
pub mod lookup;
pub mod resolv;

/// `crate::fs` of relibc, as far as the copies use it: a file that reads the bytes set by
/// `lookup::set_hosts`.
pub mod fs {
    use core::ffi::CStr;
    use std::cell::RefCell;

    thread_local! {
        pub static CONTENT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// The path type relibc takes from a C string literal.
    pub struct Path;

    impl From<&CStr> for Path {
        fn from(_: &CStr) -> Path {
            Path
        }
    }

    pub struct File(Vec<u8>);

    impl File {
        pub fn open(_path: Path, _flags: i32) -> Result<File, ()> {
            Ok(File(CONTENT.with(|c| c.borrow().clone())))
        }
    }

    impl crate::io::Read for File {
        /// As the `Read` of relibc: bytes that are not UTF-8 are an error and `text` is not
        /// touched.
        fn read_to_string(&mut self, text: &mut String) -> Result<usize, ()> {
            let read = core::str::from_utf8(&self.0).map_err(|_| ())?;
            text.push_str(read);
            Ok(read.len())
        }
    }
}

pub mod io {
    pub trait Read {
        fn read_to_string(&mut self, text: &mut String) -> Result<usize, ()>;
    }
}

pub mod header {
    pub mod fcntl {
        pub const O_RDONLY: i32 = 0;
    }
    pub mod netinet_in {
        /// The address of `struct in_addr`, in network byte order.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct in_addr {
            pub s_addr: u32,
        }
    }
}
