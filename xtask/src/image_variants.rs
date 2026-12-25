// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask image-variants [NAME...]`: builds the boot image of each variant that a user or
//! a release can choose, so that a choice whose image does not compile fails the full run of ci
//! (#1364: the init of `aws image --otel` grew past its size limit and no job built it). The
//! options of an image are read from the environment, some of them once, so each variant is
//! built by a child process of its own. The image of the VPN has its own step (`vpn image plan`).

use std::process::Command;

/// What a variant builds.
enum Image {
    /// The image of EC2 (`aws_boot_image`), with the environment of its options.
    Aws,
    Base,
    Full,
    /// The files of the Raspberry Pi 5 of a release.
    Pi5,
}

type Variant = (&'static str, Image, &'static [(&'static str, &'static str)]);

/// Every variant, with the variables `aws image` sets for its options.
const VARIANTS: [Variant; 12] = [
    ("aws", Image::Aws, &[]),
    ("aws-plain", Image::Aws, &[("STAFETO_LAYERED_ROOT", "0")]),
    ("aws-otel", Image::Aws, &[("STAFETO_OTEL", "1")]),
    (
        "aws-cost",
        Image::Aws,
        &[("STAFETO_COST", "1"), ("STAFETO_JUMBO", "1")],
    ),
    (
        "aws-profile",
        Image::Aws,
        &[
            ("STAFETO_PROFILE", "1"),
            ("STAFETO_COST", "1"),
            ("STAFETO_JUMBO", "1"),
        ],
    ),
    (
        "aws-trace",
        Image::Aws,
        &[
            ("STAFETO_TIMELINE", "1"),
            ("STAFETO_COST", "1"),
            ("STAFETO_JUMBO", "1"),
        ],
    ),
    ("aws-wake", Image::Aws, &[("STAFETO_WAKE", "1")]),
    ("aws-all-cpus", Image::Aws, &[("STAFETO_ALL_CPUS", "1")]),
    ("aws-layer-time", Image::Aws, &[("STAFETO_LAYER_TIME", "1")]),
    ("base", Image::Base, &[]),
    ("full", Image::Full, &[]),
    ("pi5", Image::Pi5, &[]),
];

fn build(image: &Image) -> Result<(), String> {
    match image {
        Image::Aws => crate::aws_boot_image().map(drop),
        Image::Base => crate::base_image::rebuild_image(crate::base_image::BASE_IMAGE).map(drop),
        Image::Full => crate::base_image::rebuild_image(crate::base_image::FULL_IMAGE).map(drop),
        Image::Pi5 => {
            crate::pi5::release_boot_files(&crate::target_dir().join("image-variants/pi5"))
        }
    }
}

fn named(name: &str) -> Result<&'static Variant, String> {
    VARIANTS.iter().find(|v| v.0 == name).ok_or_else(|| {
        let names: Vec<&str> = VARIANTS.iter().map(|v| v.0).collect();
        format!(
            "{name}: no such variant; the variants are {}",
            names.join(", ")
        )
    })
}

/// Runs the variants `names`, all of them when empty; every one runs, and the error names those
/// that did not build.
fn check_named(names: &[String]) -> Result<(), String> {
    let chosen: Vec<&Variant> = if names.is_empty() {
        VARIANTS.iter().collect()
    } else {
        names.iter().map(|n| named(n)).collect::<Result<_, _>>()?
    };
    let xtask = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut failed = Vec::new();
    for (name, _, vars) in chosen {
        let mut child = Command::new(&xtask);
        child.args(["image-variants", "--one", name]);
        for var in VARIANTS.iter().flat_map(|v| v.2) {
            child.env_remove(var.0);
        }
        child.envs(vars.iter().copied());
        println!("image-variants: {name}");
        match child.status() {
            Ok(status) if status.success() => {}
            Ok(status) => failed.push(format!("{name} ({status})")),
            Err(e) => failed.push(format!("{name} ({e})")),
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("image-variants: not built: {}", failed.join(", ")))
    }
}

/// The step of ci.
pub(crate) fn check() -> Result<(), String> {
    check_named(&[])
}

pub(crate) fn command(args: &[String]) -> Result<(), String> {
    match args {
        [flag, name] if flag == "--one" => build(&named(name)?.1),
        names => check_named(names),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_variant_has_a_name_of_its_own() {
        for (i, v) in VARIANTS.iter().enumerate() {
            assert_eq!(named(v.0).map(|n| n.0), Ok(v.0));
            assert!(VARIANTS[..i].iter().all(|w| w.0 != v.0), "{}", v.0);
        }
        assert!(command(&["no-such".to_owned()]).is_err());
    }
}
