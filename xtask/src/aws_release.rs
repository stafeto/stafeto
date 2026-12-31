// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

use super::*;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::fs;

const DISKS: [&str; 2] = ["root", "data"];
/// The disk of the VPN image (`vpn_image`).
const VPN_DISK: &str = "vpn";
/// The first release that carries the VPN disk.
const VPN_SINCE: (u64, u64, u64) = (0, 12, 0);

/// Whether release `version` (three numbers) carries the VPN disk.
fn has_vpn(version: &str) -> bool {
    let mut parts = version.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    (next(), next(), next()) >= VPN_SINCE
}

/// The images one run of `aws release` registers.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Images {
    main: bool,
    vpn: bool,
}

impl Images {
    /// Every image of `version`, or the one `--image` names.
    fn of(version: &str, only: Option<&str>) -> Result<Images, String> {
        let vpn = has_vpn(version);
        match only {
            None => Ok(Images { main: true, vpn }),
            Some("main") => Ok(Images {
                main: true,
                vpn: false,
            }),
            Some("vpn") if vpn => Ok(Images { main: false, vpn }),
            Some("vpn") => Err(format!("v{version} has no VPN disk: it starts with 0.12.0")),
            Some(_) => Err(USAGE.into()),
        }
    }
}

/// The release build supplies the disks of both images to the existing archive and checksum step.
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
    let vpn = dir.join("aws-vpn.raw");
    vpn_image::stage_release_disk(&vpn)?;
    refuse_marked(&vpn)?;
    for kind in DISKS.into_iter().chain([VPN_DISK]) {
        let out = dir.join(format!("stage/aws-{kind}.raw.xz"));
        let raw = dir.join(format!("aws-{kind}.raw"));
        xz(&raw, &out, "-c")?;
        fs::remove_file(raw).map_err(|e| e.to_string())?;
    }
    Ok(())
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

/// The sweep and the check of the account before the first upload.
fn prepare() -> Result<(), String> {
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
    Ok(())
}

/// Waits for `ami` and, when `public`, gives every account the right to launch it.
fn finish(ami: &str, public: bool) -> Result<(), String> {
    aws(&["ec2", "wait", "image-available", "--image-ids", ami])?;
    if public {
        aws(&[
            "ec2",
            "modify-image-attribute",
            "--image-id",
            ami,
            "--launch-permission",
            "Add=[{Group=all}]",
        ])?;
    }
    Ok(())
}

fn register_disks(s: &Session, version: &str, public: bool) -> Result<String, String> {
    let root = direct_snapshot(s, &s.dir.join("root.raw"), "root")?;
    let data = direct_snapshot(s, &s.dir.join("data.raw"), "data")?;
    let ami = register(s, &root, &data, &format!("stafeto-{version}"))?;
    finish(&ami, public)?;
    Ok(ami)
}

/// The VPN image: its one disk, registered with NitroTPM (`vpn_image::release_registration`).
fn register_vpn(s: &Session, version: &str, public: bool) -> Result<String, String> {
    let snap = direct_snapshot(s, &s.dir.join("vpn.raw"), VPN_DISK)?;
    let args = vpn_image::release_registration(s, &snap, version);
    let name = vpn_image::release_name(version);
    s.note("intent", Kind::Image, &name)?;
    let ami = aws_s(&args)?;
    s.note("created", Kind::Image, &ami)?;
    finish(&ami, public)?;
    Ok(ami)
}

/// The images of `images`, the main one first. The ids of the registered images, in that order.
fn register_images(
    s: &Session,
    version: &str,
    public: bool,
    images: Images,
) -> Result<(Option<String>, Option<String>), String> {
    prepare()?;
    let main = images
        .main
        .then(|| register_disks(s, version, public))
        .transpose()?;
    let vpn = images
        .vpn
        .then(|| register_vpn(s, version, public))
        .transpose()
        .map_err(|e| match &main {
            Some(_) => format!(
                "{e}; the main image of {version} is registered: run again with a fresh session and --image vpn"
            ),
            None => e,
        })?;
    Ok((main, vpn))
}

#[derive(Debug, PartialEq)]
enum Source<'a> {
    Site,
    Directory(&'a Path),
    Github,
}

impl<'a> Source<'a> {
    fn options(mut options: &'a [String]) -> Result<(Self, bool, bool, Option<&'a str>), String> {
        let (mut source, mut dry, mut public) = (Self::Site, false, false);
        let mut only = None;
        while let Some((arg, rest)) = options.split_first() {
            options = rest;
            match arg.as_str() {
                "--dry-run" if !dry => dry = true,
                "--public" if !public => public = true,
                "--image" if only.is_none() => {
                    let Some((kind, rest)) = options.split_first() else {
                        return Err(USAGE.into());
                    };
                    only = Some(kind.as_str());
                    options = rest;
                }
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
        Ok((source, dry, public, only))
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

fn manifest(source: &Source<'_>, version: &str, work: &Path) -> Result<String, String> {
    source.fetch(version, "SHA256SUMS", work)?;
    fs::read_to_string(work.join("SHA256SUMS")).map_err(|e| e.to_string())
}

/// Fetches the disk `kind` that `sums` lists and checks it; the name of its file.
fn fetch_disk(
    source: &Source<'_>,
    version: &str,
    kind: &str,
    sums: &str,
    work: &Path,
) -> Result<String, String> {
    let name = format!("stafeto-{version}-aws-{kind}.raw.xz");
    if !sums
        .lines()
        .any(|line| line.ends_with(&format!("  {name}")))
    {
        return Err(format!("v{version} manifest lacks {name}"));
    }
    source.fetch(version, &name, work)?;
    verify(work, &name, sums)?;
    Ok(name)
}

/// Every disk of `images`, fetched and checked before anything is uploaded: the kind and the
/// name of the file.
fn fetch_disks(
    source: &Source<'_>,
    version: &str,
    images: Images,
    work: &Path,
) -> Result<Vec<(&'static str, String)>, String> {
    let sums = manifest(source, version, work)?;
    let main = images.main.then_some(DISKS).into_iter().flatten();
    main.chain(images.vpn.then_some(VPN_DISK))
        .map(|kind| Ok((kind, fetch_disk(source, version, kind, &sums, work)?)))
        .collect()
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
    let (source, dry, public, only) = Source::options(options)?;
    let images = Images::of(version, only)?;
    let mut s = Session::open(Some(id.clone()))?;
    if s.ledger().exists() {
        return Err("release needs a fresh session".into());
    }
    s.version = Some(version.clone());
    let work = s.dir.join(if dry { "preview" } else { "assets" });
    fs::create_dir(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let disks = fetch_disks(&source, version, images, &work)?;
    if dry {
        s.dir = work.clone();
    }
    for (kind, name) in &disks {
        let kind = *kind;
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
    let result = register_images(&s, version, public, images);
    PREVIEW.set(None);
    let (main, vpn) = result?;
    if !dry {
        for (file, ami) in [("ami-release.txt", main), ("ami-vpn-release.txt", vpn)] {
            if let Some(ami) = ami {
                fs::write(s.dir.join(file), ami).map_err(|e| e.to_string())?;
            }
        }
    }
    println!("release {version}: session {id}, public={public}, dry-run={dry}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_tree_and_preview_use_one_source() {
        assert_eq!(
            Source::options(&[]).unwrap(),
            (Source::Site, false, false, None)
        );
        let args = ["--dry-run", "--from", "release dist", "--public"].map(String::from);
        assert_eq!(
            Source::options(&args).unwrap(),
            (
                Source::Directory(Path::new("release dist")),
                true,
                true,
                None
            )
        );
        assert!(Source::options(&["--from", "--dry-run"].map(String::from)).is_err());
        assert!(Source::options(&["--github", "--from", "dist"].map(String::from)).is_err());
        let dir = std::env::temp_dir().join(format!("release-dist-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let work = dir.join("preview");
        fs::create_dir(&work).unwrap();
        let mut sums = String::from("unused  stafeto-0.9.0-INDEX\n");
        let images = Images::of("0.9.0", None).unwrap();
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
        let disks = fetch_disks(&source, "0.9.0", images, &work).unwrap();
        fs::write(dir.join(&disks[1].1), "changed").unwrap();
        assert!(
            fetch_disks(&source, "0.9.0", images, &work)
                .unwrap_err()
                .contains("SHA256 mismatch")
        );
        assert!(
            fetch_disks(&source, "0.8.0", images, &work)
                .unwrap_err()
                .contains("manifest lacks")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_vpn_image_comes_with_releases_from_0_12_0() {
        let of = |v, only| Images::of(v, only).map(|i| (i.main, i.vpn));
        assert_eq!(of("0.11.0", None), Ok((true, false)));
        assert_eq!(of("0.12.0", None), Ok((true, true)));
        assert_eq!(of("1.0.0", None), Ok((true, true)));
        assert_eq!(of("0.12.0", Some("main")), Ok((true, false)));
        assert_eq!(of("0.12.0", Some("vpn")), Ok((false, true)));
        assert!(of("0.11.0", Some("vpn")).is_err());
        assert!(of("0.12.0", Some("all")).is_err());
        let args = ["--image", "vpn", "--public"].map(String::from);
        assert_eq!(
            Source::options(&args).unwrap(),
            (Source::Site, false, true, Some("vpn"))
        );
        assert!(Source::options(&["--image".to_owned()]).is_err());
    }

    #[test]
    fn a_manifest_without_the_vpn_disk_stops_a_release_that_has_one() {
        let dir = std::env::temp_dir().join(format!("release-novpn-{}", std::process::id()));
        let work = dir.join("preview");
        fs::create_dir_all(&work).unwrap();
        let mut sums = String::new();
        for kind in DISKS {
            let name = format!("stafeto-0.12.0-aws-{kind}.raw.xz");
            fs::write(dir.join(&name), kind).unwrap();
            writeln!(
                sums,
                "{}  {name}",
                crate::layer_seal::hex(&Sha256::digest(kind).into())
            )
            .unwrap();
        }
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
        let images = Images::of("0.12.0", None).unwrap();
        let error = fetch_disks(&Source::Directory(&dir), "0.12.0", images, &work).unwrap_err();
        assert!(error.contains("aws-vpn.raw.xz"), "{error}");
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
        for disk in DISKS.into_iter().chain([VPN_DISK]) {
            fs::write(dir.join(format!("{disk}.raw")), [7; 512]).unwrap();
        }
        let images = Images::of("1.2.3", None).unwrap();
        PREVIEW.set(Some(0));
        let result = register_images(&session, "1.2.3", true, images);
        assert_eq!(PREVIEW.replace(None), Some(3));
        let (main, vpn) = result.unwrap();
        assert_eq!(main.as_deref(), Some("ami-preview"));
        assert_eq!(vpn.as_deref(), Some("ami-preview"));
        // Three snapshots and two images; the preview gives both images one id.
        let journal = fs::read_to_string(session.ledger()).unwrap();
        let made = |kind: &str| {
            journal
                .lines()
                .filter(|l| l.starts_with(&format!("created\t{kind}\t")))
                .count()
        };
        assert_eq!((made("snapshot"), made("image")), (3, 2), "{journal}");
        assert!(journal.contains("stafeto-vpn-1.2.3"), "{journal}");
        fs::remove_dir_all(dir).unwrap();
    }
}
