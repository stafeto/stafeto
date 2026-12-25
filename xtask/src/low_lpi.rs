// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The private measurement image of the limit on the rate of LPIs (stafeto#937): a kernel that
//! takes one LPI a window after the boot check of the ITS (kernel feature `lpi-batch-one`), so
//! that the gate closes on EC2 under an ordinary load. The variable below selects it for every
//! image a command builds; `aws image --lpi-batch-one` sets it, and no release build runs with it.

/// The variable that selects the kernel: the window in microseconds, `250` or `1000`.
pub const VARIABLE: &str = "STAFETO_LPI_BATCH_ONE";

/// The window the variable asks for, `None` for the product's limit.
pub fn window() -> Result<Option<u32>, String> {
    match std::env::var_os(VARIABLE) {
        None => Ok(None),
        Some(v) => match v.to_str() {
            Some("250") => Ok(Some(250)),
            Some("1000") => Ok(Some(1000)),
            _ => Err(format!("{VARIABLE}={v:?}: the values are 250 and 1000")),
        },
    }
}

/// The builds of a release refuse to run when the variable is set, whatever its value.
pub fn refuse(command: &str) -> Result<(), String> {
    if std::env::var_os(VARIABLE).is_some() {
        return Err(format!(
            "{command}: {VARIABLE} is set; no image of a release takes the limit of a measurement"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_builds_of_a_release_refuse_the_measurement_limit() {
        // SAFETY: no other test reads or writes the variable.
        unsafe { std::env::set_var(VARIABLE, "250") };
        // An argument no command takes follows: a command without the refusal stops at it, and
        // builds nothing.
        let release = crate::release::build_command(&["--bogus".into()]);
        let pi5 = crate::pi5::run(&["--release-image".into(), "--bogus".into()]);
        // SAFETY: as above.
        unsafe { std::env::remove_var(VARIABLE) };
        for refused in [release, pi5] {
            let why = refused.expect_err("a release was built with the limit of a measurement");
            assert!(why.contains("no image of a release"), "{why}");
        }
        assert!(refuse("release-build").is_ok());
        // The image command does not take the flag of the image public. The test calls the check
        // of the flags alone: the command itself would ask AWS first.
        for extra in ["--public", "--publish", "--disk"] {
            let args = ["--cost", "--lpi-batch-one", extra].map(String::from);
            let why = crate::aws::low_limit_image(&args).expect_err("a public measurement image");
            assert!(why.contains("private image"), "{why}");
        }
    }
}
