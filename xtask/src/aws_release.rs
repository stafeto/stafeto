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
    let vpn_boot = vpn_image::stage_release_disk(&vpn)?;
    crate::image_has_build_name(&vpn_boot, &commit[..8])?;
    refuse_marked(&vpn)?;
    for kind in DISKS.into_iter().chain([VPN_DISK]) {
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
    #[cfg(test)]
    if let Some(answer) = tests::watch(args) {
        return Some(answer);
    }
    let value = match args {
        ["ec2", "describe-instances", ..] => String::new(),
        ["ec2", "get-ebs-encryption-by-default", ..] => "False".into(),
        ["ebs", "start-snapshot", ..] => {
            PREVIEW.set(Some(n + 1));
            format!("snap-preview-{n}")
        }
        ["ec2", "register-image", ..] if args.iter().any(|a| a.starts_with("stafeto-vpn-")) => {
            "ami-preview-vpn".into()
        }
        ["ec2", "register-image", ..] => "ami-preview".into(),
        ["ec2", "describe-images", ..]
        | ["ebs", "put-snapshot-block" | "complete-snapshot", ..]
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

/// The file of the session that holds the id of an image of each kind.
const MAIN_ID: &str = "ami-release.txt";
const VPN_ID: &str = "ami-vpn-release.txt";

/// Keeps the id of a registered image at once, so that a later failure loses none.
fn keep_id(s: &Session, file: &str, ami: &str) -> Result<(), String> {
    fs::write(s.dir.join(file), ami).map_err(|e| format!("{file}: {e}"))
}

/// What to do when an image is registered and a later step failed: finish that image. A second
/// upload is never needed.
fn unfinished(s: &Session, version: &str, kind: &str, file: &str, public: bool) -> String {
    let next = if public {
        format!(
            "`cargo xtask aws release {version} --session <new> --image {kind} --public --ami <id>`"
        )
    } else {
        "`aws ec2 wait image-available --image-ids <id>`".to_owned()
    };
    format!(
        "the {kind} image of {version} is registered, its id is in target/aws/{}/{file}: upload nothing again, finish it with {next}",
        s.id
    )
}

fn register_disks(s: &Session, version: &str, public: bool) -> Result<String, String> {
    let root = direct_snapshot(s, &s.dir.join("root.raw"), "root")?;
    let data = direct_snapshot(s, &s.dir.join("data.raw"), "data")?;
    let ami = register(s, &root, &data, &format!("stafeto-{version}"))?;
    keep_id(s, MAIN_ID, &ami)?;
    finish(&ami, public)
        .map_err(|e| format!("{e}; {}", unfinished(s, version, "main", MAIN_ID, public)))?;
    Ok(ami)
}

/// The VPN image: its one disk, registered with NitroTPM (`vpn_image::release_registration`).
/// It stays private: `publish` makes it public after its checks.
fn register_vpn(s: &Session, version: &str) -> Result<String, String> {
    let snap = direct_snapshot(s, &s.dir.join("vpn.raw"), VPN_DISK)?;
    let args = vpn_image::release_registration(s, &snap, version);
    let name = vpn_image::release_name(version);
    s.note("intent", Kind::Image, &name)?;
    let ami = aws_s(&args)?;
    s.note("created", Kind::Image, &ami)?;
    keep_id(s, VPN_ID, &ami)?;
    finish(&ami, false)
        .map_err(|e| format!("{e}; {}", unfinished(s, version, "vpn", VPN_ID, false)))?;
    Ok(ami)
}

/// The images of `images`, the main one first. `public` is for the main image alone. The ids of
/// the registered images, in that order.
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
        .transpose()
        .map_err(|e| {
            if !images.vpn {
                e
            } else if s.dir.join(MAIN_ID).exists() {
                format!(
                    "{e}; the VPN image is not registered: run with a fresh session and --image vpn"
                )
            } else {
                format!("{e}; no image is registered: run both again with a fresh session")
            }
        })?;
    let vpn = images
        .vpn
        .then(|| register_vpn(s, version))
        .transpose()
        .map_err(|e| match &main {
            // Once the VPN image is registered, the message already says what is left to do.
            Some(_) if !s.dir.join(VPN_ID).exists() => format!(
                "{e}; the main image of {version} is registered: run again with a fresh session and --image vpn"
            ),
            _ => e,
        })?;
    Ok((main, vpn))
}

/// Whether the answer of `describe-images` is the image of the release: its name and its
/// `version` tag.
fn release_image(found: &str, name: &str, version: &str) -> Result<(), String> {
    if found.trim() == format!("{name}\t{version}") {
        return Ok(());
    }
    Err(format!(
        "the id is not the image {name} of this account with the tag version={version}: nothing is published"
    ))
}

/// Makes the registered image `ami` of `kind` public. Nothing is uploaded or registered.
fn publish(version: &str, kind: &str, ami: &str, dry: bool) -> Result<(), String> {
    let name = match kind {
        "vpn" => vpn_image::release_name(version),
        _ => format!("stafeto-{version}"),
    };
    let found = aws(&[
        "ec2",
        "describe-images",
        "--owners",
        "self",
        "--image-ids",
        ami,
        "--query",
        "Images[].[Name,Tags[?Key=='version']|[0].Value]",
    ])?;
    // A preview has no account to ask.
    if !dry {
        release_image(&found, &name, version)?;
    }
    finish(ami, true)
}

#[derive(Debug, PartialEq)]
enum Source<'a> {
    Site,
    Directory(&'a Path),
    Github,
}

/// The options of `aws release` after the session.
#[derive(Debug, PartialEq)]
struct Options<'a> {
    source: Source<'a>,
    dry: bool,
    public: bool,
    /// The value of `--image`.
    only: Option<&'a str>,
    /// The value of `--ami`: the registered image to make public.
    ami: Option<&'a str>,
}

impl<'a> Source<'a> {
    fn options(mut options: &'a [String]) -> Result<Options<'a>, String> {
        let (mut source, mut dry, mut public) = (Self::Site, false, false);
        let (mut only, mut ami) = (None, None);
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
                "--ami" if ami.is_none() => {
                    let Some((id, rest)) = options.split_first() else {
                        return Err(USAGE.into());
                    };
                    if !id.starts_with("ami-")
                        || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    {
                        return Err(USAGE.into());
                    }
                    ami = Some(id.as_str());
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
        // `--ami` publishes one named image that is registered already: it downloads nothing.
        if ami.is_some() && (!public || only.is_none() || source != Self::Site) {
            return Err(USAGE.into());
        }
        if public && only == Some("vpn") && ami.is_none() {
            return Err("the VPN image is made public after its checks on EC2: register it with --image vpn, then --image vpn --public --ami <id>".into());
        }
        Ok(Options {
            source,
            dry,
            public,
            only,
            ami,
        })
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
    let Options {
        source,
        dry,
        public,
        only,
        ami,
    } = Source::options(options)?;
    let images = Images::of(version, only)?;
    if let (Some(ami), Some(kind)) = (ami, only) {
        if dry {
            PREVIEW.set(Some(0));
        }
        let result = publish(version, kind, ami, dry);
        PREVIEW.set(None);
        result?;
        println!("release {version}: the {kind} image is public, dry-run={dry}");
        return Ok(());
    }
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
    result?;
    if public && images.vpn {
        println!(
            "release {version}: the VPN image is registered privately; after its checks on EC2 publish it with --session <new> --image vpn --public --ami <the id in target/aws/{id}/{VPN_ID}>"
        );
    }
    println!("release {version}: session {id}, public={public}, dry-run={dry}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// The AWS calls a preview of this thread made, and the word of the call that fails.
        static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static FAILS: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    pub(super) fn watch(args: &[&str]) -> Option<Result<String, String>> {
        let line = args.join(" ");
        CALLS.with_borrow_mut(|calls| calls.push(line.clone()));
        FAILS
            .get()
            .filter(|word| line.contains(word))
            .map(|word| Err(format!("{word}: refused")))
    }

    /// A session of its own directory with the unpacked disks of both images.
    fn session(tag: &str) -> Session {
        let dir = std::env::temp_dir().join(format!("release-{tag}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for disk in DISKS.into_iter().chain([VPN_DISK]) {
            fs::write(dir.join(format!("{disk}.raw")), [7; 512]).unwrap();
        }
        Session {
            id: "123".into(),
            dir,
            version: Some("1.2.3".into()),
        }
    }

    /// `register_images` of both images in a preview, with the call of `fails` refused.
    fn preview_of(
        s: &Session,
        public: bool,
        fails: Option<&'static str>,
    ) -> Result<(Option<String>, Option<String>), String> {
        CALLS.with_borrow_mut(Vec::clear);
        FAILS.set(fails);
        PREVIEW.set(Some(0));
        let result = register_images(s, "1.2.3", public, Images::of("1.2.3", None).unwrap());
        PREVIEW.set(None);
        FAILS.set(None);
        result
    }

    fn calls(word: &str) -> Vec<String> {
        CALLS.with_borrow(|c| c.iter().filter(|l| l.contains(word)).cloned().collect())
    }

    #[test]
    fn public_publishes_the_main_image_and_leaves_the_vpn_image_private() {
        let s = session("public");
        preview_of(&s, true, None).unwrap();
        let published = calls("modify-image-attribute");
        assert_eq!(published.len(), 1, "{published:?}");
        assert!(
            published[0].contains("--image-id ami-preview "),
            "{published:?}"
        );
        fs::remove_dir_all(&s.dir).unwrap();
    }

    #[test]
    fn the_vpn_image_is_published_by_its_id_and_uploads_nothing() {
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(Source::options(&args(&["--image", "vpn", "--public"])).is_err());
        assert!(Source::options(&args(&["--public", "--ami", "ami-0ab"])).is_err());
        assert!(Source::options(&args(&["--image", "vpn", "--ami", "ami-0ab"])).is_err());
        assert!(Source::options(&args(&["--image", "vpn", "--public", "--ami", "0ab"])).is_err());
        let line = args(&["--image", "vpn", "--public", "--ami", "ami-0ab"]);
        assert_eq!(Source::options(&line).unwrap().ami, Some("ami-0ab"));
        CALLS.with_borrow_mut(Vec::clear);
        PREVIEW.set(Some(0));
        publish("1.2.3", "vpn", "ami-0ab", true).unwrap();
        PREVIEW.set(None);
        let made = CALLS.with_borrow(Vec::clone);
        assert_eq!(made.len(), 3, "{made:?}");
        assert!(
            made[0].starts_with("ec2 describe-images --owners self"),
            "{made:?}"
        );
        assert!(made[1].starts_with("ec2 wait image-available"), "{made:?}");
        assert!(made[2].starts_with("ec2 modify-image-attribute --image-id ami-0ab"));
    }

    #[test]
    fn only_the_image_of_the_release_is_published() {
        let name = "stafeto-vpn-0.12.0";
        release_image("stafeto-vpn-0.12.0\t0.12.0\n", name, "0.12.0").unwrap();
        for found in [
            "",
            "stafeto-0.12.0\t0.12.0",
            "stafeto-vpn-9999-1\tNone",
            "stafeto-vpn-0.12.0\t0.11.0",
        ] {
            assert!(release_image(found, name, "0.12.0").is_err(), "{found}");
        }
    }

    #[test]
    fn a_failure_after_the_registration_keeps_the_id_and_asks_for_no_upload() {
        for (tag, public, word, file, next) in [
            (
                "main-wait",
                false,
                "ami-preview --",
                MAIN_ID,
                "wait image-available",
            ),
            (
                "main-open",
                true,
                "modify-image-attribute",
                MAIN_ID,
                "--image main --public --ami",
            ),
            (
                "vpn-wait",
                true,
                "ami-preview-vpn",
                VPN_ID,
                "wait image-available",
            ),
        ] {
            let s = session(tag);
            let word: &'static str = if word == "ami-preview --" {
                "image-available --image-ids ami-preview"
            } else {
                word
            };
            let error = preview_of(&s, public, Some(word)).unwrap_err();
            assert!(s.dir.join(file).is_file(), "{tag}: {error}");
            assert!(error.contains("upload nothing again"), "{tag}: {error}");
            assert!(error.contains(next), "{tag}: {error}");
            assert!(!error.contains("run again"), "{tag}: {error}");
            fs::remove_dir_all(&s.dir).unwrap();
        }
    }

    #[test]
    fn a_main_image_that_was_never_registered_asks_for_both_again() {
        let s = session("main-none");
        let error = preview_of(&s, false, Some("register-image")).unwrap_err();
        assert!(error.contains("run both again"), "{error}");
        assert!(!error.contains("--image vpn"), "{error}");
        fs::remove_dir_all(&s.dir).unwrap();
        let s = session("main-there");
        let error = preview_of(&s, true, Some("modify-image-attribute")).unwrap_err();
        assert!(error.contains("--image vpn"), "{error}");
        assert!(!error.contains("run both again"), "{error}");
        fs::remove_dir_all(&s.dir).unwrap();
    }

    #[test]
    fn published_tree_and_preview_use_one_source() {
        let none = Source::options(&[]).unwrap();
        assert_eq!(
            (none.source, none.dry, none.public, none.only, none.ami),
            (Source::Site, false, false, None, None)
        );
        let args = ["--dry-run", "--from", "release dist", "--public"].map(String::from);
        let all = Source::options(&args).unwrap();
        assert_eq!(all.source, Source::Directory(Path::new("release dist")));
        assert!(all.dry && all.public && all.only.is_none());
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
        let args = ["--image", "vpn"].map(String::from);
        assert_eq!(Source::options(&args).unwrap().only, Some("vpn"));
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
        assert_eq!(vpn.as_deref(), Some("ami-preview-vpn"));
        // Three snapshots and two images.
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
