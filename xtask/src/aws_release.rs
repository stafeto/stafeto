// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::fs;

const DISKS: [&str; 2] = ["root", "data"];

/// The release build supplies both disks to the existing archive and checksum step.
pub(crate) fn stage_disks() -> Result<(), String> {
    crate::armed::refuse_off("aws-layered-check --stage-disks")?;
    crate::low_lpi::refuse("aws-layered-check --stage-disks")?;
    let dir = crate::release::directory();
    let image = crate::aws_boot_image()?;
    let commit = crate::pkg::commit()?;
    crate::image_has_build_name(&image, &commit[..8])?;
    crate::net_try::gate_aws_image(&image)?;
    make_disk(&[], Variant::Normal, &dir.join("aws-root.raw"))?;
    crate::armed::require(&dir.join("aws-root.raw"))?;
    refuse_marked(&dir.join("aws-root.raw"))?;
    data_image::make(&dir.join("aws-data.raw"), data_image::DEFAULT_SIZE)?;
    for kind in DISKS {
        let out = dir.join(format!("stage/aws-{kind}.raw.xz"));
        let raw = dir.join(format!("aws-{kind}.raw"));
        xz(&raw, &out, "-c")?;
        fs::remove_file(raw).map_err(|e| e.to_string())?;
    }
    // release-build has run its check before these disks exist.
    crate::release::check_build_paths(&[&dir.join("stage")])
}

fn xz(input: &Path, output: &Path, mode: &str) -> Result<(), String> {
    let file = fs::File::create_new(output).map_err(|e| format!("{}: {e}", output.display()))?;
    let status = Command::new("xz")
        .arg(mode)
        .arg(input)
        .stdout(file)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("xz {}: {status}", input.display()));
    }
    Ok(())
}

fn verify(dir: &Path, name: &str, sums: &str) -> Result<(), String> {
    let mut rows = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter(|(_, file)| *file == name);
    let (want, _) = rows
        .next()
        .ok_or_else(|| format!("missing checksum: {name}"))?;
    if rows.next().is_some() {
        return Err(format!("duplicate checksum: {name}"));
    }
    let mut disk = fs::File::open(dir.join(name)).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; BLOCK];
    loop {
        let n = disk.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if crate::layer_seal::hex(&hash.finalize().into()) != want {
        return Err(format!("SHA256 mismatch: {name}"));
    }
    Ok(())
}

// Intercept at the same synchronous boundary as the fake CLI, including
// startup sweep and every nonzero EBS block. Preview has its own directory.
thread_local! {static PREVIEW:Cell<Option<usize>>=const {Cell::new(None)};}

pub(super) fn preview(args: &[&str]) -> Option<Result<String, String>> {
    let n = PREVIEW.get()?;
    println!("dry-run: aws --profile {PROFILE} --region {REGION} --output text {args:?}");
    let value = match args {
        ["ec2", "describe-instances", ..] => String::new(),
        ["ec2", "get-ebs-encryption-by-default", ..] => "False".into(),
        ["ebs", "start-snapshot", ..] => {
            PREVIEW.set(Some(n + 1));
            format!("snap-preview-{n}")
        }
        ["ec2", "register-image", ..] => "ami-preview".into(),
        ["ebs", "put-snapshot-block" | "complete-snapshot", ..]
        | ["ec2", "wait" | "modify-image-attribute", ..] => String::new(),
        _ => return Some(Err(format!("unexpected release call: {args:?}"))),
    };
    Some(Ok(value))
}

fn register_disks(s: &Session, version: &str, public: bool) -> Result<String, String> {
    startup_sweep("release", false)?;
    if aws(&[
        "ec2",
        "get-ebs-encryption-by-default",
        "--query",
        "EbsEncryptionByDefault",
    ])? != "False"
    {
        return Err("release requires unencrypted snapshots".into());
    }
    let root = direct_snapshot(s, &s.dir.join("root.raw"), "root")?;
    let data = direct_snapshot(s, &s.dir.join("data.raw"), "data")?;
    let ami = register(s, &root, &data, &format!("stafeto-{version}"))?;
    aws(&["ec2", "wait", "image-available", "--image-ids", &ami])?;
    if public {
        aws(&[
            "ec2",
            "modify-image-attribute",
            "--image-id",
            &ami,
            "--launch-permission",
            "Add=[{Group=all}]",
        ])?;
    }
    Ok(ami)
}

#[derive(Debug, PartialEq)]
enum Source<'a> {
    Site,
    Directory(&'a Path),
    Github,
}

impl<'a> Source<'a> {
    fn options(mut options: &'a [String]) -> Result<(Self, bool, bool), String> {
        let (mut source, mut dry, mut public) = (Self::Site, false, false);
        while let Some((arg, rest)) = options.split_first() {
            options = rest;
            match arg.as_str() {
                "--dry-run" if !dry => dry = true,
                "--public" if !public => public = true,
                "--github" if source == Self::Site => source = Self::Github,
                "--from" if source == Self::Site => {
                    let Some((path, rest)) = options.split_first() else {
                        return Err(USAGE.into());
                    };
                    if path.is_empty() || path.starts_with('-') {
                        return Err(USAGE.into());
                    }
                    source = Self::Directory(Path::new(path));
                    options = rest;
                }
                _ => return Err(USAGE.into()),
            }
        }
        Ok((source, dry, public))
    }

    fn fetch(&self, version: &str, name: &str, work: &Path) -> Result<(), String> {
        let out = work.join(name);
        let mut cmd = match self {
            Self::Directory(dir) => {
                let path = dir.join(name);
                println!("release: {}", path.display());
                return fs::copy(&path, out)
                    .map(|_| ())
                    .map_err(|e| format!("{}: {e}", path.display()));
            }
            Self::Site => {
                let url = format!("https://releases.stafeto.org/v{version}/{name}");
                println!("release: {url}");
                let mut c = Command::new("curl");
                c.args([
                    "-q",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--location",
                    "--proto",
                    "=https",
                    "--output",
                ])
                .arg(out)
                .arg(url);
                c
            }
            Self::Github => {
                println!("release: stafeto/stafeto v{version} {name}");
                let mut c = Command::new("gh");
                c.args([
                    "release",
                    "download",
                    &format!("v{version}"),
                    "--repo",
                    "stafeto/stafeto",
                    "--pattern",
                    name,
                    "--dir",
                ])
                .arg(work);
                c
            }
        };
        if !cmd.status().map_err(|e| e.to_string())?.success() {
            return Err(format!("release download failed: {name}"));
        }
        Ok(())
    }
}

fn fetch_disks(source: &Source<'_>, version: &str, work: &Path) -> Result<[String; 2], String> {
    source.fetch(version, "SHA256SUMS", work)?;
    let sums = fs::read_to_string(work.join("SHA256SUMS")).map_err(|e| e.to_string())?;
    let names = DISKS.map(|k| format!("stafeto-{version}-aws-{k}.raw.xz"));
    for name in &names {
        if !sums
            .lines()
            .any(|line| line.ends_with(&format!("  {name}")))
        {
            return Err(format!("v{version} manifest lacks {name}"));
        }
        source.fetch(version, name, work)?;
        verify(work, name, &sums)?;
    }
    Ok(names)
}

/// A marked disk (`aws_otel::Mark`: the debug image, an image built with `--no-watchdog`) is
/// neither staged nor registered as a release.
pub(crate) fn refuse_marked(disk: &Path) -> Result<(), String> {
    if let Some(mark) = crate::aws_otel::marked(disk)? {
        return Err(format!(
            "{}: the disk of {} is not published",
            disk.display(),
            mark.image()
        ));
    }
    Ok(())
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    let [version, flag, id, options @ ..] = args else {
        return Err(USAGE.into());
    };
    if flag != "--session"
        || version.split('.').count() != 3
        || !version
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err(USAGE.into());
    }
    let (source, dry, public) = Source::options(options)?;
    let mut s = Session::open(Some(id.clone()))?;
    if s.ledger().exists() {
        return Err("release needs a fresh session".into());
    }
    s.version = Some(version.clone());
    let work = s.dir.join(if dry { "preview" } else { "assets" });
    fs::create_dir(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let names = fetch_disks(&source, version, &work)?;
    if dry {
        s.dir = work.clone();
    }
    for (name, kind) in names.iter().zip(DISKS) {
        let raw = s.dir.join(format!("{kind}.raw"));
        xz(&work.join(name), &raw, "-dc")?;
        let len = raw.metadata().map_err(|e| e.to_string())?.len();
        if len == 0
            || !len.is_multiple_of(512)
            || (kind == "data" && len != data_image::DEFAULT_SIZE)
        {
            return Err(format!("invalid {kind} disk length {len}"));
        }
        refuse_marked(&raw)?;
    }
    if dry {
        PREVIEW.set(Some(0));
    }
    let result = register_disks(&s, version, public);
    PREVIEW.set(None);
    let ami = result?;
    if !dry {
        fs::write(s.dir.join("ami-release.txt"), ami).map_err(|e| e.to_string())?;
    }
    println!("release {version}: session {id}, public={public}, dry-run={dry}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_tree_and_preview_use_one_source() {
        assert_eq!(Source::options(&[]).unwrap(), (Source::Site, false, false));
        let args = ["--dry-run", "--from", "release dist", "--public"].map(String::from);
        assert_eq!(
            Source::options(&args).unwrap(),
            (Source::Directory(Path::new("release dist")), true, true)
        );
        assert!(Source::options(&["--from", "--dry-run"].map(String::from)).is_err());
        assert!(Source::options(&["--github", "--from", "dist"].map(String::from)).is_err());
        let dir = std::env::temp_dir().join(format!("release-dist-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let work = dir.join("preview");
        fs::create_dir(&work).unwrap();
        let mut sums = String::from("unused  stafeto-0.9.0-INDEX\n");
        for kind in DISKS {
            let name = format!("stafeto-0.9.0-aws-{kind}.raw.xz");
            fs::write(dir.join(&name), kind).unwrap();
            writeln!(
                sums,
                "{}  {name}",
                crate::layer_seal::hex(&Sha256::digest(kind).into())
            )
            .unwrap();
        }
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
        let source = Source::Directory(&dir);
        let names = fetch_disks(&source, "0.9.0", &work).unwrap();
        fs::write(dir.join(&names[1]), "changed").unwrap();
        assert!(
            fetch_disks(&source, "0.9.0", &work)
                .unwrap_err()
                .contains("SHA256 mismatch")
        );
        assert!(
            fetch_disks(&source, "0.8.0", &work)
                .unwrap_err()
                .contains("manifest lacks")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn release_checks_the_exact_asset_once() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let name = "Cargo.toml";
        let row = format!(
            "{}  {name}\n",
            crate::layer_seal::hex(&Sha256::digest(include_bytes!("../Cargo.toml")).into())
        );
        verify(dir, name, &row).unwrap();
        for bad in [
            row.repeat(2),
            row.replace(name, "other"),
            format!("{}  {name}", "0".repeat(64)),
        ] {
            assert!(verify(dir, name, &bad).is_err());
        }
    }

    #[test]
    fn preview_runs_both_uploads_and_never_invokes_the_cli() {
        let dir = std::env::temp_dir().join(format!("release-preview-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let session = Session {
            id: "123".into(),
            dir: dir.clone(),
            version: Some("1.2.3".into()),
        };
        for disk in DISKS {
            fs::write(dir.join(format!("{disk}.raw")), [7; 512]).unwrap();
        }
        PREVIEW.set(Some(0));
        let result = register_disks(&session, "1.2.3", true);
        assert_eq!(PREVIEW.replace(None), Some(2));
        assert_eq!(result.unwrap(), "ami-preview");
        assert_eq!(session.live().len(), 3);
        fs::remove_dir_all(dir).unwrap();
    }
}
