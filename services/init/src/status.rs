// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The status page (`proto_init::status`), as init hands it to its reader.

use abi::Access;

/// The access of the reader's mapping of the page. The deliberate break `break-status-write`
/// gives the reader the right to write it.
pub fn reader_access() -> Access {
    if cfg!(feature = "break-status-write") {
        Access::ReadWrite
    } else {
        Access::Read
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reader_of_the_status_page_may_only_read_it() {
        assert_eq!(reader_access(), Access::Read, "the reader may only read");
    }
}
