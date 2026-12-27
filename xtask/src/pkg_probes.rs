// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probes of the packages (docs/packages.md):
//!
//! * `dist-licenses`: the release archive of each image carries the notices
//!   of the packages it holds and no others, and no archive carries the
//!   notices of F-Stack unless F-Stack is in it;
//! * `pkg-identity`: the flat images and the packages give the same bytes at
//!   the same paths, the repository is whole and a package builds again to
//!   the same bytes;
//! * `pkg-ci`: `pkg-build`, `repo`, `pkg-identity` and `dist-licenses` in a
//!   row, which is what the job `pkg` of CI runs.
//!
//! `stage_licenses` is also what `release-build` uses to give `tools/dist.py`
//! the notices of the packages of each image.

use crate::notices;
use crate::packages::{self, Package};
use crate::pkg::{self, Built};
use crate::repo;
use bootimg::BootImage;
use bootimg::rootfs::Rootfs;
use pkgfmt::Package as PackageFile;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// What only F-Stack's notices say.
const FSTACK_MARKERS: [&str; 4] = [
    "THL A29 Limited",
    "Files of the build under the four-clause BSD licence ask for these",
    "Henrik Vestergaard Draboel",
    "Jukka Antero Ukkonen",
];
/// The packages whose notices may hold the marks above.
const FSTACK_PACKAGES: [&str; 2] = ["f-stack", "nginx-fast"];
const LICENSES: &str = "/usr/share/licenses";

fn has_files(p: &Package) -> bool {
    !(p.files.is_empty() && p.dirs.is_empty())
}

fn options(names: Vec<String>, out: Option<PathBuf>) -> pkg::Options {
    pkg::Options {
        names,
        key: None,
        cert: None,
        time: None,
        out,
        recipe: false,
        replace: Vec::new(),
        previous: None,
        perturb: Vec::new(),
        perturb_content: Vec::new(),
        remove: Vec::new(),
        packages_only: false,
    }
}

/// A release key of the probe with a certificate of the development root: the files `.key` and
/// `.cert` in `target/keys`, as `--key` and `--cert` take them.
fn probe_key(tree: &Path, name: &str) -> Result<(PathBuf, PathBuf), String> {
    use pkgfmt::cert::{Certificate, PURPOSE_PACKAGES};
    const DAY: u64 = 86_400;
    let dev = crate::keys::dev_keys(tree)?;
    let dir = tree.join("target").join("keys");
    let (_, key) = crate::keys::load_or_generate(crate::keys::Role::Release, name, &dir, tree)?;
    let from = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        / DAY
        * DAY;
    let cert = Certificate::issue(
        &dev.root_seed,
        dev.root.name,
        key.name,
        key.public,
        PURPOSE_PACKAGES,
        from,
        from + 396 * DAY,
    );
    let path = dir.join(format!("{name}.cert"));
    std::fs::write(&path, cert.to_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((dir.join(format!("{name}.key")), path))
}

fn stpkg_names(dir: &Path) -> Result<BTreeSet<String>, String> {
    Ok(std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".stpkg"))
        .collect())
}

fn copy_files(from: &Path, to: &Path, keep: impl Fn(&str) -> bool) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_file() && keep(&name) {
            std::fs::copy(entry.path(), to.join(&name)).map_err(|e| format!("{name}: {e}"))?;
        }
    }
    Ok(())
}

fn sha_of(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = [0u8; 64];
    Ok(pkgfmt::sha::hex(&pkgfmt::sha::sha256(&bytes), &mut buf).to_string())
}

/// Step 8 of `pkg-identity`: `built` is the repository of step 1 (development key).
///
/// A published repository is made from `built` by signing its packages with a first probe key.
/// A build that carries from it keeps the files of the others byte for byte at their addresses.
/// Two packages are changed on purpose: one with its recipe and its content (`freedoom`: the
/// recipe line and one more file), which is built again and gets the next release; one with its
/// recipe alone (`nano`: the bytes it installs are the same), which is carried by content with
/// its release, its file and the recipe of the anchor.
/// Signing with a second probe key changes only the last page of the new package and leaves the
/// carried ones. An image built from the files of the run takes the signed files over its own
/// and keeps every other file.
fn carry_over(built: &Path) -> Result<(), String> {
    use crate::{keys, pkg_sign};
    let tree = crate::root();
    let dev = keys::dev_keys(&tree)?;
    let work = crate::target_dir().join("carry-test");
    let _ = std::fs::remove_dir_all(&work);
    let (published, next, signed) = (
        work.join("published"),
        work.join("next"),
        work.join("signed"),
    );
    // The published repository: the packages of step 1 signed by the first probe key.
    copy_files(built, &published, |n| n.ends_with(".stpkg"))?;
    let (key1, cert1) = probe_key(&tree, "stafeto-probe-release-1")?;
    let first = keys::signing(Some(&key1), Some(&cert1), &tree)?;
    let none = BTreeSet::new();
    pkg_sign::sign_dir(
        &published,
        &first,
        &pkg_sign::Setting {
            development: dev.release.name,
            roots: &[dev.root],
            direct: &[],
            revocations: &[],
            carried: &none,
            time: None,
        },
    )?;
    repo::from_files(
        &published,
        &repo::Options {
            key: Some(key1.clone()),
            cert: Some(cert1.clone()),
            ..repo::Options::default()
        },
    )?;
    let old_text = std::fs::read_to_string(published.join("INDEX")).map_err(|e| e.to_string())?;
    let old_index = pkgfmt::index::Index::parse(&old_text).map_err(|e| e.to_string())?;
    let old: BTreeMap<String, (String, String, String, String)> = old_index
        .entries()
        .map(|e| {
            (
                e.name.to_string(),
                (
                    e.version.to_string(),
                    e.file.to_string(),
                    e.sha256.to_string(),
                    e.recipe.to_string(),
                ),
            )
        })
        .collect();
    // The build that carries, with the recipe of one package changed.
    let changed = "freedoom";
    let recipe_only = "nano";
    repo::run(&repo::Options {
        sources: false,
        dir: Some(next.clone()),
        previous: Some(published.display().to_string()),
        perturb: vec![changed.to_string(), recipe_only.to_string()],
        perturb_content: vec![changed.to_string()],
        ..repo::Options::default()
    })?;
    let text = std::fs::read_to_string(next.join("INDEX")).map_err(|e| e.to_string())?;
    let index = pkgfmt::index::Index::parse(&text).map_err(|e| e.to_string())?;
    let mut carried = 0;
    for e in index.entries() {
        let (version, file, sha, recipe) = old
            .get(e.name)
            .ok_or_else(|| format!("pkg-identity: {} is not in the published index", e.name))?;
        if e.name == changed {
            let (v, r) = version
                .rsplit_once('-')
                .ok_or("version without a release")?;
            let wanted = format!("{v}-{}", r.parse::<u64>().map_err(|e| e.to_string())? + 1);
            if e.version != wanted || e.sha256 == sha || e.file.contains('/') {
                return Err(format!(
                    "pkg-identity: the changed package {changed} should be {wanted} with a file of its own: {e:?}"
                ));
            }
        } else {
            if e.version != *version || e.file != file || e.sha256 != *sha {
                return Err(format!(
                    "pkg-identity: {} should be carried unchanged with the file {file}: {e:?}",
                    e.name
                ));
            }
            let kept = std::fs::read(next.join(file)).map_err(|e| e.to_string())?;
            if kept != std::fs::read(published.join(file)).map_err(|e| e.to_string())? {
                return Err(format!(
                    "pkg-identity: the carried file of {} differs",
                    e.name
                ));
            }
            // A package carried by content keeps the recipe of the anchor, so
            // that the next build compares its content again.
            if e.name == recipe_only && e.recipe != *recipe {
                return Err(format!(
                    "pkg-identity: {recipe_only} changed only its recipe and should be carried by content with the recipe {recipe}: {e:?}"
                ));
            }
            carried += 1;
        }
    }
    repo::check(&next, &[dev.root])?;
    println!(
        "pkg-identity: carried from the published index: {carried} packages with the same bytes and address ({recipe_only} with only its recipe changed, by content), {changed} (recipe and content changed) one release up"
    );
    // The second probe key signs again what the development key signed.
    copy_files(&next, &signed, |n| {
        n.ends_with(".stpkg") || n == repo::CARRIED
    })?;
    let (key2, cert2) = probe_key(&tree, "stafeto-probe-release-2")?;
    let second = keys::signing(Some(&key2), Some(&cert2), &tree)?;
    let listed: BTreeSet<String> = repo::read_carried(&signed)?.into_keys().collect();
    let done = pkg_sign::sign_dir(
        &signed,
        &second,
        &pkg_sign::Setting {
            development: dev.release.name,
            roots: &[dev.root],
            direct: &[],
            revocations: &[],
            carried: &listed,
            time: None,
        },
    )?;
    let new_name = pkg::file_name(
        packages::load()?
            .iter()
            .find(|p| p.name == changed)
            .ok_or("no package freedoom")?,
    );
    if done.signed != [new_name.clone()] || done.kept.len() != carried {
        return Err(format!(
            "pkg-identity: pkg-sign should sign {new_name} alone and keep {carried}: {done:?}"
        ));
    }
    for name in stpkg_names(&signed)? {
        let (before, after) = (
            std::fs::read(next.join(&name)).map_err(|e| e.to_string())?,
            std::fs::read(signed.join(&name)).map_err(|e| e.to_string())?,
        );
        let page = pkgfmt::container::TRAILER_SIZE;
        let same_body = before.len() == after.len()
            && before[..before.len() - page] == after[..after.len() - page];
        if !same_body || (name == new_name) == (before == after) {
            return Err(format!(
                "pkg-identity: pkg-sign changed {name} beyond its last page, or left the new package as it was"
            ));
        }
        if name != new_name && before != after {
            return Err(format!("pkg-identity: pkg-sign touched the carried {name}"));
        }
    }
    repo::from_files(
        &signed,
        &repo::Options {
            key: Some(key2),
            cert: Some(cert2),
            ..repo::Options::default()
        },
    )?;
    repo::check(&signed, &[dev.root])?;
    println!(
        "pkg-identity: pkg-sign changed the last page of {new_name} and left {} carried files as they were",
        done.kept.len()
    );
    // The image of this run holds the carried files and the new one; the signed files go in.
    let image = crate::base_image::rebuild_image(crate::base_image::FULL_IMAGE)?;
    let copy = work.join("boot-full.img");
    std::fs::copy(&image, &copy).map_err(|e| format!("{}: {e}", image.display()))?;
    let n = pkg_sign::repack(&copy, &signed)?;
    let before = std::fs::read(&image).map_err(|e| e.to_string())?;
    let after = std::fs::read(&copy).map_err(|e| e.to_string())?;
    let (b, a) = (
        BootImage::parse(&before).map_err(|e| e.to_string())?,
        BootImage::parse(&after).map_err(|e| e.to_string())?,
    );
    let sha_of_bytes = |d: &[u8]| {
        let mut buf = [0u8; 64];
        pkgfmt::sha::hex(&pkgfmt::sha::sha256(d), &mut buf).to_string()
    };
    let names_of_image: BTreeSet<String> = a
        .files()
        .filter(|f| f.name.ends_with(".stpkg"))
        .map(|f| f.name.to_string())
        .collect();
    if names_of_image != stpkg_names(&signed)? {
        return Err(format!(
            "pkg-identity: the image holds {names_of_image:?}, the signed directory {:?}",
            stpkg_names(&signed)?
        ));
    }
    for f in a.files() {
        let before_file = b.files().find(|g| g.name == f.name);
        if f.name.ends_with(".stpkg") {
            if sha_of_bytes(f.data) != sha_of(&signed.join(f.name))? {
                return Err(format!(
                    "pkg-identity: {} of the image is not the signed file",
                    f.name
                ));
            }
        } else if before_file.map(|g| sha_of_bytes(g.data)) != Some(sha_of_bytes(f.data)) {
            return Err(format!("pkg-identity: image-repack changed {}", f.name));
        }
    }
    println!(
        "pkg-identity: image-repack put {n} signed package files into boot-full.img, every other file of the image as it was"
    );
    crate::carry::set_releases(BTreeMap::new());
    Ok(())
}

/// The notices of one package as files: path below
/// `/usr/share/licenses/<name>/` and bytes.
fn notice_files(file: &PackageFile<'_>, name: &str) -> Vec<(String, Vec<u8>)> {
    let base = format!("{LICENSES}/{name}/");
    (0..file.rootfs.len() as u32)
        .filter_map(|n| {
            let e = file.rootfs.entry(n);
            let rest = e.path.strip_prefix(&base)?;
            (!e.is_directory()).then(|| (rest.to_string(), file.content(n).to_vec()))
        })
        .collect()
}

/// Lays the notices of the packages of the image `image` out in
/// `target/dist-licenses/<flavour>/<name>/`, with `packages.txt` (name,
/// version-release, licence) and `sources.txt` (the packages and those linked
/// into them). The notices come from the package files in `packages`, the
/// bytes the archive of the image will hold.
pub fn stage_licenses(image: &str, flavour: &str, packages: &Path) -> Result<PathBuf, String> {
    let dir = crate::target_dir().join("dist-licenses").join(flavour);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut rows = String::new();
    let mut sources: BTreeSet<String> = BTreeSet::new();
    for p in packages::of_image(image)?.into_iter().filter(has_files) {
        let path = packages.join(pkg::file_name(&p));
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = PackageFile::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        for (rest, data) in notice_files(&file, &p.name) {
            let path = dir.join(&p.name).join(&rest);
            std::fs::create_dir_all(path.parent().expect("has a parent"))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            std::fs::write(&path, data).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        rows += &format!(
            "{}\t{}-{}\t{}\n",
            p.name, file.meta.version, file.meta.release, file.meta.license
        );
        sources.insert(p.name.clone());
        sources.extend(p.build_depends.iter().cloned());
    }
    std::fs::write(dir.join("packages.txt"), rows).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("sources.txt"),
        sources.into_iter().collect::<Vec<_>>().join("\n") + "\n",
    )
    .map_err(|e| e.to_string())?;
    Ok(dir)
}

// ---- dist-licenses ----

fn say(check: &str) {
    println!("dist-licenses: {check} ok");
}

fn tar_members(archive: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("tar")
        .arg("-tf")
        .arg(archive)
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    if !out.status.success() {
        return Err(format!("{}: tar failed", archive.display()));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// Whether the archive holds a mark of F-Stack or a name of its files outside
/// the members whose names hold one of `allowed`.
fn scan(archive: &Path, allowed: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new("python3");
    cmd.arg("-I")
        .arg(crate::root().join("tools/pkg-source.py"))
        .arg("scan")
        .arg(archive);
    for m in FSTACK_MARKERS {
        cmd.args(["--marker", m]);
    }
    for n in ["FSTACK-LICENSE", "f-stack"] {
        cmd.args(["--forbid-name", n]);
    }
    for a in allowed {
        cmd.args(["--allow-path", a]);
    }
    let out = cmd.output().map_err(|e| format!("pkg-source.py: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

/// Which packages of a repository hold a mark of F-Stack's notices in any of
/// their files.
fn marked_packages(dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
    {
        if entry.path().extension().is_none_or(|e| e != "stpkg") {
            continue;
        }
        let bytes = std::fs::read(entry.path()).map_err(|e| e.to_string())?;
        let file =
            PackageFile::parse(&bytes).map_err(|e| format!("{}: {e}", entry.path().display()))?;
        for n in 0..file.rootfs.len() as u32 {
            let content = file.content(n);
            if FSTACK_MARKERS
                .iter()
                .any(|m| content.windows(m.len()).any(|w| w == m.as_bytes()))
            {
                found.insert(file.meta.name.to_string());
            }
        }
    }
    Ok(found)
}

/// The packages of the image `image` that have files.
fn image_packages(image: &str) -> Result<Vec<Package>, String> {
    Ok(packages::of_image(image)?
        .into_iter()
        .filter(has_files)
        .collect())
}

/// The packages whose files hold a mark of F-Stack's notices in the image,
/// and whether a file of the image that is no package holds one.
fn marked_in_image(image: &Path) -> Result<(BTreeSet<String>, bool), String> {
    let bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    let parsed = BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", image.display()))?;
    let holds = |data: &[u8]| {
        FSTACK_MARKERS
            .iter()
            .any(|m| data.windows(m.len()).any(|w| w == m.as_bytes()))
    };
    let (mut found, mut stray) = (BTreeSet::new(), false);
    for f in parsed.files() {
        if f.name.ends_with(".stpkg") {
            let file = PackageFile::parse(f.data).map_err(|e| format!("{}: {e}", f.name))?;
            if (0..file.rootfs.len() as u32).any(|n| holds(file.content(n))) {
                found.insert(file.meta.name.to_string());
            }
        } else if holds(f.data) {
            stray = true;
        }
    }
    Ok((found, stray))
}

/// The names of the packages whose files an image holds.
fn package_names_in_image(image: &Path) -> Result<BTreeSet<String>, String> {
    let bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    let parsed = BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", image.display()))?;
    let mut names = BTreeSet::new();
    for f in parsed.files().filter(|f| f.name.ends_with(".stpkg")) {
        let file = PackageFile::parse(f.data).map_err(|e| format!("{}: {e}", f.name))?;
        names.insert(file.meta.name.to_string());
    }
    Ok(names)
}

/// The names under `LICENSES/packages/` of an archive, with their files.
fn archive_notices(archive: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let mut seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in tar_members(archive)? {
        if let Some((_, rest)) = m.split_once("/LICENSES/packages/")
            && let Some((name, file)) = rest.split_once('/')
        {
            seen.entry(name.to_string())
                .or_default()
                .insert(file.to_string());
        }
    }
    Ok(seen)
}

/// The archive of the image `flavour` holds the notices of the packages of
/// the image and no others.
fn check_archive_notices(archive: &Path, image: &str) -> Result<(), String> {
    let seen = archive_notices(archive)?;
    let want: BTreeSet<String> = image_packages(image)?.into_iter().map(|p| p.name).collect();
    let have: BTreeSet<String> = seen.keys().cloned().collect();
    if want != have {
        return Err(format!(
            "dist-licenses: {} holds LICENSES/packages/ of {have:?}, the packages of {image} are {want:?}",
            archive.display()
        ));
    }
    for (name, files) in &seen {
        for needed in ["LICENSE", "SOURCE"] {
            if !files.contains(needed) {
                return Err(format!(
                    "dist-licenses: {} has no LICENSES/packages/{name}/{needed}",
                    archive.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn dist_licenses() -> Result<(), String> {
    let started = std::time::Instant::now();
    crate::release::dist()?;
    let release = crate::release::directory();
    let dir = release.join("pkg");
    let version = env!("CARGO_PKG_VERSION");
    let dist = crate::target_dir().join("dist");
    let archive = |name: &str| dist.join(format!("stafeto-{version}-{name}.tar.xz"));
    // 1: every mark is in the package of F-Stack, so a mark that has gone
    // from the notices cannot make the probe pass without saying so.
    let marked = marked_packages(&dir)?;
    let fstack = std::fs::read(
        dir.join(pkg::file_name(
            &packages::load()?
                .into_iter()
                .find(|p| p.name == "f-stack")
                .ok_or("no package f-stack")?,
        )),
    )
    .map_err(|e| format!("f-stack package: {e}"))?;
    let file = PackageFile::parse(&fstack).map_err(|e| e.to_string())?;
    let all_text: Vec<u8> = notice_files(&file, "f-stack")
        .into_iter()
        .flat_map(|(_, d)| d)
        .collect();
    for m in FSTACK_MARKERS {
        if !all_text.windows(m.len()).any(|w| w == m.as_bytes()) {
            return Err(format!(
                "dist-licenses: the mark {m:?} is not in the notices of the package f-stack: it no longer marks anything"
            ));
        }
    }
    say("the marks of F-Stack are in its package");
    // 2: the kernel archive and the archive of the base image carry no
    // notice of F-Stack; the archive of the full image carries them under
    // LICENSES/packages/f-stack/ and nginx-fast/ alone (the image inside is
    // checked below, file by file).
    for name in ["kernel", "aarch64-virt-base", "pi5"] {
        scan(&archive(name), &[]).map_err(|e| format!("dist-licenses: {e}"))?;
    }
    scan(
        &archive("aarch64-virt-full"),
        &[
            "/LICENSES/packages/f-stack/",
            "/LICENSES/packages/nginx-fast/",
            "/boot-full.img",
        ],
    )
    .map_err(|e| format!("dist-licenses: {e}"))?;
    say(
        "the kernel, base and Raspberry Pi 5 archives carry no notice of F-Stack, the full archive only under its packages",
    );
    // 3: LICENSES/packages/ of each archive are the packages of its image.
    check_archive_notices(&archive("aarch64-virt-base"), crate::base_image::BASE_IMAGE)?;
    check_archive_notices(&archive("aarch64-virt-full"), crate::base_image::FULL_IMAGE)?;
    check_archive_notices(&archive("pi5"), crate::pi5::SHELL_NET_IMAGE)?;
    say(
        "LICENSES/packages/ of the base, full and Raspberry Pi 5 archives are the packages of their images",
    );
    // 4: the images. The base image holds no mark; the full image holds them
    // in the packages of F-Stack alone.
    let (in_base, stray) = marked_in_image(&release.join(crate::base_image::BASE_IMAGE))?;
    if !in_base.is_empty() || stray {
        return Err(format!(
            "dist-licenses: boot-base.img holds marks of F-Stack ({in_base:?}, outside packages: {stray})"
        ));
    }
    let (in_full, stray) = marked_in_image(&release.join(crate::base_image::FULL_IMAGE))?;
    if stray || in_full != FSTACK_PACKAGES.iter().map(|s| s.to_string()).collect() {
        return Err(format!(
            "dist-licenses: boot-full.img holds marks of F-Stack in {in_full:?} (outside packages: {stray}), want {FSTACK_PACKAGES:?}"
        ));
    }
    let (in_pi5, stray) = marked_in_image(&crate::release::pi5_image(&release))?;
    if !in_pi5.is_empty() || stray {
        return Err(format!(
            "dist-licenses: the image of the Raspberry Pi 5 holds marks of F-Stack ({in_pi5:?}, outside packages: {stray})"
        ));
    }
    say("boot-base.img holds no notice of F-Stack, boot-full.img only in f-stack and nginx-fast");
    // 5: the full image built without F-Stack holds no mark at all, and no
    // package of F-Stack or that links it.
    let without: &'static str = Box::leak(packages::without_image("f-stack").into_boxed_str());
    let image = crate::base_image::rebuild_image(without)?;
    let (in_without, stray) = marked_in_image(&image)?;
    if !in_without.is_empty() || stray {
        return Err(format!(
            "dist-licenses: {without} holds marks of F-Stack ({in_without:?}, outside packages: {stray})"
        ));
    }
    let names = package_names_in_image(&image)?;
    if let Some(left) = FSTACK_PACKAGES.iter().find(|n| names.contains(**n)) {
        return Err(format!("dist-licenses: {without} holds the package {left}"));
    }
    say("the full image without f-stack holds no notice of F-Stack and no package that links it");
    // 6: the marks stay in F-Stack's packages, and every package passes the policy.
    let stray: Vec<_> = marked
        .iter()
        .filter(|n| !FSTACK_PACKAGES.contains(&n.as_str()))
        .collect();
    if !stray.is_empty() {
        return Err(format!(
            "dist-licenses: the notices of F-Stack are in {stray:?}, which do not link it"
        ));
    }
    let n = repo::check(&dir, &[crate::keys::dev_keys(&crate::root())?.root])?;
    say(&format!(
        "the notices of F-Stack are in {marked:?} alone, {n} packages pass the policy"
    ));
    // The package that links F-Stack carries them with it.
    if !marked.contains("nginx-fast") {
        return Err(
            "dist-licenses: nginx-fast links F-Stack and carries none of its notices".into(),
        );
    }
    // 7: the sources of the GPL packages.
    crate::run_cmd(
        Command::new("python3")
            .arg(crate::root().join("tools/pkg-source.py"))
            .arg("check")
            .arg("--repo")
            .arg(&dir),
    )?;
    say("the GPL packages come with the sources their descriptions pin");
    let cache = crate::target_dir().join("dist-cache");
    let size = dir_size(&cache);
    println!(
        "dist-licenses: {:.0} s, target/dist-cache holds {} bytes",
        started.elapsed().as_secs_f64(),
        size
    );
    Ok(())
}

fn dir_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| {
                    let p = e.path();
                    if p.is_dir() {
                        dir_size(&p)
                    } else {
                        e.metadata().map_or(0, |m| m.len())
                    }
                })
                .sum()
        })
        .unwrap_or(0)
}

// ---- pkg-identity ----

/// How long the machine of the full image has to boot and answer the
/// commands of the probe, on TCG.
const BOOT_WITHIN: std::time::Duration = std::time::Duration::from_secs(120);

/// The pages of its own quota that init keeps free after the services of an
/// image started: the reserve of the base table (init sizes the pool of the
/// process service so that this much stays free).
const FREE_PAGES_MIN: u64 = init::table::base::INIT_RESERVE_PAGES;

/// What init printed of its pages after the services started: the free pages
/// (`init: free pages N of M`) and the pool of the process service (`init:
/// pool of posix N pages, ...`). Fails when init says the pool is short of
/// POOL_MIN_PAGES, or the free pages are under the reserve.
fn init_pages<S: AsRef<str>>(name: &str, lines: &[S]) -> Result<(u64, u64), String> {
    let number = |prefix: &str| {
        lines.iter().find_map(|l| {
            let rest = l.as_ref().strip_prefix(prefix)?;
            rest.split(' ').next()?.parse::<u64>().ok()
        })
    };
    let min = init::table::base::POOL_MIN_PAGES;
    let pool = number("init: pool of posix ")
        .ok_or_else(|| format!("{name}: init printed no line of the pool of posix"))?;
    if let Some(short) = number("init: the pool of posix is short by ") {
        return Err(format!(
            "{name}: pool of posix {pool} pages, under POOL_MIN_PAGES {min} (services/init/src/table/base.rs): short by {short} pages"
        ));
    }
    let free = number("init: free pages ")
        .ok_or_else(|| format!("{name}: init printed no line of free pages"))?;
    if free < FREE_PAGES_MIN {
        return Err(format!(
            "{name}: init has {free} free pages, under INIT_RESERVE_PAGES {FREE_PAGES_MIN}; raise INIT_SLACK_PAGES by {} (services/init/src/table/base.rs)",
            FREE_PAGES_MIN - free
        ));
    }
    Ok((free, pool))
}

/// The package files an image holds in its container: name and bytes.
fn layers_of(image: &BootImage<'_>) -> Vec<(String, Vec<u8>)> {
    image
        .files()
        .filter(|f| f.name.ends_with(".stpkg"))
        .map(|f| (f.name.to_string(), f.data.to_vec()))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut buf = [0u8; 64];
    pkgfmt::sha::hex(&pkgfmt::sha::sha256(bytes), &mut buf).to_string()
}

/// The package files of the image at `path` are, byte for byte, the files
/// the index of the repository in `dir` names, one for each package that
/// has files; gives their names.
fn same_as_index(name: &str, path: &Path, dir: &Path) -> Result<BTreeSet<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image = BootImage::parse(&bytes).map_err(|e| format!("{name}: {e}"))?;
    let text = std::fs::read_to_string(dir.join("INDEX")).map_err(|e| format!("INDEX: {e}"))?;
    let index = pkgfmt::index::Index::parse(&text).map_err(|e| format!("INDEX: {e}"))?;
    let mut held = BTreeSet::new();
    for (file, data) in layers_of(&image) {
        let entry = index
            .entries()
            .find(|e| e.file == file)
            .ok_or_else(|| format!("{name}: {file} is in no record of the index"))?;
        if entry.sha256 != sha256_hex(&data) {
            return Err(format!(
                "{name}: the SHA-256 of {file} is not the index's: the image holds another build of the package"
            ));
        }
        held.insert(entry.name.to_string());
    }
    Ok(held)
}

/// No file of a package is in the table `rootfs` of the image at `path`; a
/// directory of a package is there only above other entries of the table.
fn table_holds_no_package_path(
    name: &str,
    path: &Path,
    packages: &[Package],
) -> Result<usize, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image = BootImage::parse(&bytes).map_err(|e| format!("{name}: {e}"))?;
    let table = image
        .files()
        .find(|f| f.name == "rootfs")
        .ok_or_else(|| format!("{name}: no rootfs"))?;
    let table = Rootfs::parse(table.data, image.count()).map_err(|e| format!("{name}: {e}"))?;
    let owned = |path: &str| {
        packages
            .iter()
            .any(|p| p.files.iter().any(|(f, _)| f == path) || p.dirs.iter().any(|d| d == path))
    };
    let mut entries = 0;
    for n in 0..table.len() as u32 {
        let e = table.entry(n);
        entries += 1;
        if !owned(e.path) {
            continue;
        }
        let above = (0..table.len() as u32)
            .any(|m| table.entry(m).path.starts_with(&format!("{}/", e.path)));
        if !e.is_directory() || !above {
            return Err(format!(
                "{name}: the table rootfs holds {}, a path of a package",
                e.path
            ));
        }
    }
    Ok(entries)
}

/// The lines a command of the shell wrote, with the echo of the command and
/// the prompt left out.
fn shell(run: &mut crate::qemu::Run, command: &str) -> Result<Vec<String>, String> {
    let from = run.lines().len();
    run.send(command)?;
    run.expect(command, crate::DIALOG_STEP)?;
    run.expect("# ", crate::DIALOG_STEP)?;
    Ok(crate::init_lines::without(&run.lines()[from..])
        .iter()
        .filter(|l| !l.contains(command))
        .cloned()
        .collect())
}

/// Boots the image at `path` on the machine of the base and the full image
/// (TCG), runs `check` at the prompt of the shell, and fails when the log
/// of ramfs says a layer was not attached.
fn boot(
    name: &str,
    path: &Path,
    check: impl FnOnce(&mut crate::qemu::Run) -> Result<(), String>,
) -> Result<(f64, f64, u64, u64), String> {
    let kernel = crate::build(crate::Variant::Normal)?;
    let mut cmd = crate::qemu::command(crate::base_image::machine(name), &kernel.image, Some(path));
    cmd.args(crate::qemu::HEADLESS);
    // An empty disk for the package service, new for each run.
    let store = path.with_file_name(format!("store-pkg-identity-{name}"));
    crate::qemu::store_file(&store, crate::STORE_BYTES, true)?;
    cmd.args(crate::base_image::machine_args(&store));
    let started = std::time::Instant::now();
    let mut run = crate::qemu::Run::start(cmd, crate::qemu::Input::Pipe)?;
    let mut services = 0.0;
    let talked = (|| {
        run.expect(crate::SERVICES_STARTED, BOOT_WITHIN)?;
        services = started.elapsed().as_secs_f64();
        run.expect("# ", crate::DIALOG_STEP)?;
        check(&mut run)
    })();
    let output = run.stop();
    crate::symbolize::backtrace(&output.lines, &kernel.elf);
    talked.map_err(|e| format!("{name}: {e}"))?;
    if let Some(line) = output.lines.iter().find(|l| l.contains("not attached")) {
        return Err(format!("{name}: {line}"));
    }
    // What init has left of its quota once the services are up, and the pool
    // it gave the process service: the free pages stay at the reserve.
    let (free, pool) = init_pages(name, &output.lines)?;
    let took = started.elapsed();
    if took > BOOT_WITHIN {
        return Err(format!("{name}: the run took {:.0} s", took.as_secs_f64()));
    }
    Ok((services, took.as_secs_f64(), free, pool))
}

/// The entries of `/usr/share/licenses`, as `ls -1` lists them.
fn licence_directories(run: &mut crate::qemu::Run) -> Result<BTreeSet<String>, String> {
    Ok(shell(run, "ls -1 /usr/share/licenses")?
        .into_iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// The blocks of two builds equal in all but the time and the signature.
fn same_but_signature(a: &Built, b: &Built) -> Result<(), String> {
    let (bytes_a, bytes_b) = (
        std::fs::read(&a.path).map_err(|e| e.to_string())?,
        std::fs::read(&b.path).map_err(|e| e.to_string())?,
    );
    let (fa, fb) = (
        PackageFile::parse(&bytes_a).map_err(|e| e.to_string())?,
        PackageFile::parse(&bytes_b).map_err(|e| e.to_string())?,
    );
    let name = &a.package.name;
    if fa.covered() != fb.covered() {
        return Err(format!(
            "pkg-identity: the covered bytes of {name} differ between two builds"
        ));
    }
    let (ta, tb) = (fa.trailer, fb.trailer);
    if (ta.kind, ta.covered, ta.digest, ta.key, ta.certificate)
        != (tb.kind, tb.covered, tb.digest, tb.key, tb.certificate)
    {
        return Err(format!(
            "pkg-identity: the trailers of {name} differ in more than the time and the signature"
        ));
    }
    if ta.time == tb.time || ta.signature == tb.signature {
        return Err(format!(
            "pkg-identity: the two builds of {name} were signed at one time"
        ));
    }
    Ok(())
}

pub fn identity() -> Result<(), String> {
    let started = std::time::Instant::now();
    // 1: the repository and the images: the images take the package files
    // the repository was made of.
    let dir = crate::target_dir().join("repo-identity");
    repo::run(&repo::Options {
        sources: false,
        dir: Some(dir.clone()),
        ..repo::parse_options(&[])?
    })?;
    let full = crate::base_image::build_image(crate::base_image::FULL_IMAGE)?;
    let base = crate::base_image::build_image(crate::base_image::BASE_IMAGE)?;
    let all = packages::load()?;
    let with_files: Vec<Package> = all.iter().filter(|p| has_files(p)).cloned().collect();
    let base_packages: Vec<Package> = with_files
        .iter()
        .filter(|p| p.kind == packages::Kind::Base)
        .cloned()
        .collect();
    // 2: each package file in an image is the file of the index.
    let want =
        |list: &[Package]| -> BTreeSet<String> { list.iter().map(|p| p.name.clone()).collect() };
    for (name, path, list) in [
        (crate::base_image::FULL_IMAGE, &full, &with_files),
        (crate::base_image::BASE_IMAGE, &base, &base_packages),
    ] {
        let held = same_as_index(name, path, &dir)?;
        if held != want(list) {
            return Err(format!(
                "pkg-identity: {name} holds the packages {held:?}, wanted {:?}",
                want(list)
            ));
        }
        println!(
            "pkg-identity: {} package files of {name} are the files of the index, byte for byte",
            held.len()
        );
    }
    // 3: the table of an image holds the paths of the system alone.
    for (name, path) in [
        (crate::base_image::FULL_IMAGE, &full),
        (crate::base_image::BASE_IMAGE, &base),
    ] {
        let n = table_holds_no_package_path(name, path, &with_files)?;
        println!(
            "pkg-identity: the {n} entries of the table rootfs of {name} are paths of the system"
        );
    }
    // The notices of every package are in its package file, and the notices
    // of F-Stack are in the files of its two packages alone, not in the
    // container of an image as files of their own.
    for (name, path, list) in [
        (crate::base_image::FULL_IMAGE, &full, &with_files),
        (crate::base_image::BASE_IMAGE, &base, &base_packages),
    ] {
        for p in list {
            notices::image_has_package_notices(path, name, &p.name)?;
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let image = BootImage::parse(&bytes).map_err(|e| format!("{name}: {e}"))?;
        if let Some(f) = image.files().find(|f| f.name.starts_with("FSTACK-")) {
            return Err(format!(
                "pkg-identity: the container of {name} holds {}, a notice of F-Stack outside its packages",
                f.name
            ));
        }
        println!(
            "pkg-identity: the notices of the {} packages of {name} are whole in their package files, the container holds none of F-Stack's",
            list.len()
        );
    }
    // 4: the index and the packages.
    let n = repo::check(&dir, &[crate::keys::dev_keys(&crate::root())?.root])?;
    println!("pkg-identity: repo --check: {n} packages whole and signed");
    // 5: the full image in QEMU: the program of a package with its mode, the
    // licence of another in its directory, the directories of the notices.
    let licence = notices::licence_text("freedoom")?;
    let (services, took, free, pool) = boot(crate::base_image::FULL_IMAGE, &full, |run| {
        let listing = shell(run, "ls -l /bin/doom")?;
        let doom = with_files
            .iter()
            .find(|p| p.name == "doomgeneric")
            .ok_or("no package doomgeneric")?;
        let (_, source) = doom
            .files
            .iter()
            .find(|(path, _)| path == "/bin/doom")
            .ok_or("doomgeneric names no /bin/doom")?;
        let wanted = if source.starts_with("link:") {
            'l'
        } else {
            '-'
        };
        if !listing
            .iter()
            .any(|l| l.starts_with(wanted) && l.contains("rwxr-xr-x") && l.ends_with("/bin/doom"))
        {
            return Err(format!("ls -l /bin/doom gave {listing:?}"));
        }
        let text = shell(run, "cat /usr/share/licenses/freedoom/LICENSE")?;
        let wanted: Vec<&str> = std::str::from_utf8(&licence)
            .map_err(|e| e.to_string())?
            .lines()
            .collect();
        // The terminal turns each LF into CR LF; the file has CR LF itself.
        let got: Vec<&str> = text.iter().map(|l| l.trim_end_matches('\r')).collect();
        if let Some(at) = (0..got.len().max(wanted.len())).find(|&i| got.get(i) != wanted.get(i)) {
            return Err(format!(
                "cat /usr/share/licenses/freedoom/LICENSE gave {} lines, the licence text has {}: line {} is {:?}, wanted {:?}",
                got.len(),
                wanted.len(),
                at + 1,
                got.get(at),
                wanted.get(at)
            ));
        }
        let dirs = shell(run, "find /usr/share/licenses -type d | wc -l")?;
        println!("pkg-identity: find counts {dirs:?} directories under /usr/share/licenses");
        let mut names = want(&with_files);
        names.insert("stafeto".into());
        let held = licence_directories(run)?;
        if held != names {
            return Err(format!(
                "/usr/share/licenses holds {held:?}, the packages of the image and stafeto are {names:?}"
            ));
        }
        Ok(())
    })?;
    println!(
        "pkg-identity: {} in QEMU: ls -l /bin/doom, the licence of freedoom, the directories of the notices, no layer left out (services started after {services:.1} s, the checks done after {took:.1} s, init has {free} free pages, the pool of posix {pool} pages)",
        crate::base_image::FULL_IMAGE
    );
    // 6: the base image in QEMU: no game, the notices of the base packages, the screen and the keys.
    let (services, took, free, pool) = boot(crate::base_image::BASE_IMAGE, &base, |run| {
        // The services of the screen and of the keys came up.
        for line in ["virtio-gpu: screen ready", "input: QEMU Virtio Keyboard"] {
            run.expect_bytes(line.as_bytes(), crate::DIALOG_STEP)?;
        }
        let missing = shell(run, "ls /bin/doom")?;
        if !missing
            .iter()
            .any(|l| l.contains("No such file or directory"))
        {
            return Err(format!("ls /bin/doom gave {missing:?}"));
        }
        let mut names = want(&base_packages);
        names.insert("stafeto".into());
        let held = licence_directories(run)?;
        if held != names {
            return Err(format!(
                "/usr/share/licenses holds {held:?}, the base packages and stafeto are {names:?}"
            ));
        }
        Ok(())
    })?;
    println!(
        "pkg-identity: {} in QEMU: no /bin/doom, the notices of the base packages and of the system, no layer left out (services started after {services:.1} s, the checks done after {took:.1} s, init has {free} free pages, the pool of posix {pool} pages)",
        crate::base_image::BASE_IMAGE
    );
    // 7: a package builds again to the same bytes.
    let (first, second) = (
        crate::target_dir().join("pkg-again-1"),
        crate::target_dir().join("pkg-again-2"),
    );
    let names = vec!["freedoom".to_string(), "busybox".to_string()];
    // SAFETY: xtask is one thread here.
    unsafe { std::env::set_var("SOURCE_DATE_EPOCH", "1700000000") };
    // Two times inside the term of the certificate of the development key.
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        / 86_400
        * 86_400;
    let a = pkg::build(&pkg::Options {
        time: Some(today + 1000),
        ..options(names.clone(), Some(first))
    })?;
    let b = pkg::build(&pkg::Options {
        time: Some(today + 2000),
        ..options(names, Some(second))
    })?;
    for (x, y) in a.iter().zip(&b) {
        same_but_signature(x, y)?;
    }
    println!(
        "pkg-identity: two builds of freedoom and busybox agree byte for byte but for the time and the signature"
    );
    // 8: the packages of a published index are carried, signed again and put into an image.
    carry_over(&dir)?;
    println!("pkg-identity: {:.0} s", started.elapsed().as_secs_f64());
    Ok(())
}

/// `cargo xtask pkg-ci [index]`: the gates of the packages. `index` leaves out `dist-licenses`,
/// which a run of `ci` on GitHub gives a share of its own.
pub fn ci(part: Option<&str>) -> Result<(), String> {
    let index_alone = match part {
        None => false,
        Some("index") => true,
        Some(_) => return Err("usage: cargo xtask pkg-ci [index]".to_owned()),
    };
    let started = std::time::Instant::now();
    pkg::command(&[])?;
    repo::command(&[])?;
    crate::abi_fingerprint::command(&["--check".into()])?;
    identity()?;
    if !index_alone {
        dist_licenses()?;
    }
    println!("pkg-ci: {:.0} s", started.elapsed().as_secs_f64());
    Ok(())
}

#[cfg(test)]
mod init_pages_tests {
    use super::*;

    fn lines(free: u64, pool: u64, short: Option<u64>) -> Vec<String> {
        let mut v = vec![
            format!("init: pool of posix {pool} pages, minimum 52120, reserve 16384"),
            "init: services started".to_owned(),
            format!("init: free pages {free} of 127000"),
        ];
        if let Some(k) = short {
            v.insert(
                1,
                format!("init: the pool of posix is short by {k} pages of POOL_MIN_PAGES"),
            );
        }
        v
    }

    #[test]
    fn free_pages_at_the_reserve_and_a_pool_pass() {
        assert_eq!(
            init_pages("x", &lines(FREE_PAGES_MIN, 67_927, None)),
            Ok((FREE_PAGES_MIN, 67_927))
        );
    }

    #[test]
    fn a_short_pool_fails_with_the_shortfall() {
        let e = init_pages("x", &lines(FREE_PAGES_MIN, 52_120, Some(40))).unwrap_err();
        assert!(
            e.contains("POOL_MIN_PAGES") && e.contains("short by 40"),
            "{e}"
        );
    }

    #[test]
    fn free_pages_under_the_reserve_name_the_slack_to_raise() {
        let e = init_pages("x", &lines(FREE_PAGES_MIN - 9, 60_000, None)).unwrap_err();
        assert!(e.contains("raise INIT_SLACK_PAGES by 9"), "{e}");
    }

    #[test]
    fn a_missing_line_fails() {
        assert!(init_pages("x", &["init: free pages 20000 of 1".to_owned()]).is_err());
    }
}
