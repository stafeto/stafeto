// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The refusal of a release or an image built over a local clone of the fork
//! (`STAFETO_RELIBC_LOCAL`, tools/build-relibc.py): the stamp of such a build
//! starts with `local:`, and what ships must hold the pinned commit, which the
//! notices name.

use std::path::Path;

/// The stamps of the two relibc builds under `root`.
const STAMPS: [&str; 2] = ["target/relibc/stamp", "target/libc-so/relibc/stamp"];

/// The first stamp under `root` that a local clone made, or the variable
/// itself when it is set.
fn local_source(root: &Path, variable: bool) -> Option<String> {
    if variable {
        return Some("STAFETO_RELIBC_LOCAL is set".to_owned());
    }
    STAMPS.iter().find_map(|stamp| {
        let text = std::fs::read_to_string(root.join(stamp)).ok()?;
        text.starts_with("local:")
            .then(|| format!("{stamp} was made from a local clone"))
    })
}

fn refuse_in(root: &Path, variable: bool) -> Result<(), String> {
    match local_source(root, variable) {
        Some(why) => Err(format!(
            "{why}: a release or an image ships the pinned relibc only; remove STAFETO_RELIBC_LOCAL and run `cargo xtask relibc` again"
        )),
        None => Ok(()),
    }
}

/// Ends a release or an image build that would ship an unpublished relibc.
pub fn refuse() -> Result<(), String> {
    refuse_in(
        &crate::root(),
        std::env::var_os("STAFETO_RELIBC_LOCAL").is_some(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(root: &Path, name: &str, text: &str) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn a_stamp_of_a_local_clone_is_refused() {
        let dir = std::env::temp_dir().join(format!("local-relibc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(refuse_in(&dir, false).is_ok());
        stamp(&dir, STAMPS[0], "d30e1e51 nightly\n");
        stamp(&dir, STAMPS[1], "d30e1e51 nightly\n");
        assert!(refuse_in(&dir, false).is_ok());
        stamp(&dir, STAMPS[1], "local:abcdef nightly\n");
        let why = refuse_in(&dir, false).unwrap_err();
        assert!(why.contains("libc-so") && why.contains("local clone"));
        stamp(&dir, STAMPS[1], "d30e1e51 nightly\n");
        stamp(&dir, STAMPS[0], "local:abcdef nightly\n");
        assert!(refuse_in(&dir, false).is_err());
        stamp(&dir, STAMPS[0], "d30e1e51 nightly\n");
        assert!(refuse_in(&dir, true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
