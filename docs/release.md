# Releases

A release is a tag `v<version>` on a commit of `main`. From the series 0.8 the files are built, signed and published on the owner's Mac by one program, `tools/sign/stafeto-sign`, as `docs/release-local.md` says; this page is the procedure of each release. The chain of GitHub Actions of the earlier releases (`.github/workflows/release.yml` and `publish-packages.yml`) is described further down, under "The chain of GitHub Actions"; it stays in the tree for the time the workflows run again and is not the gate.

## The package host

Every image names the official repository of its series in `/etc/pkg/official`, and the release tools read the same place. The one setting is the file `packages/host.txt`: a single line with the address of the host with no slash at the end, `https://pkg.stafeto.org` (Cloudflare R2, bucket `stafeto-packages`, set up as `docs/release-local.md` says). The address of a series is `<host>/<series>/aarch64`. `xtask/src/pkg.rs` (`host()` and `official_address()`) and `tools/pkg_host.py` (used by `tools/dist.py` and `tools/pages.py`) read the file, and a host test fails when another place of the tree holds the address of the pages. The host names `pkg.stafeto.org` from the series 0.8 on; an older series keeps the address its images carry. An image names the host it was built with, and the index names every file by a relative path, so a move of the host with the DNS record alone needs no new signature of a record.

## How a release goes

1. Set the version in one place: `version` under `[workspace.package]` in the root `Cargo.toml`, run `cargo update --workspace` to refresh `Cargo.lock`, and for a version without a suffix run `cargo xtask abi --freeze` too (see "Series and ABI"). The version is a commit of its own, after the notes and the documents.
2. Merge the change to `main` and get a green complete GitHub run on the commit that is to be tagged ("Before the tag", item 4). Keep its log.
3. Set the tag on the commit and keep it local until the files are signed:

       git tag -a v0.8.0 -m "stafeto 0.8.0"

4. Build, sign and upload with the signer (`docs/release-local.md`). It makes a clean worktree of the tag, runs `release-build` (the check of the ABI fingerprint, the packages carried from the signed index of the series when it is published and built otherwise, both boot images, the kernel, the files of the Raspberry Pi 5 and the stage of `tools/dist.py`), then `release-check`, `pkg-sign`, `image-repack` for both images and the image of the Raspberry Pi 5, `repo --from --official --relative --serial-after` and `repo --check --official`. It refuses an unknown tag, a tag whose `Cargo.toml` names another version, a worktree with changes and an `INDEX` of another series, makes the archives, uploads the package files first and `revoked`, `INDEX.sig` and `INDEX` last, and puts the archives into the bucket of the releases under `v<version>/`. The build may run for up to two hours:

       tools/sign/stafeto-sign release v0.8.0

   The files of the build stay in `~/scratchpad/stafeto-release/v0.8.0/input` and the archives in `~/scratchpad/stafeto-release/v0.8.0/dist` (the files of "What the release holds").
5. When the index cache has run out (the index and its signature are uploaded with `Cache-Control: max-age=300`, so five minutes after the upload), check what clients see:

       cargo xtask repo --check --official --remote https://<PKG_HOST>/<series>/aarch64

6. The owner publishes the archives and the notes (the release of `stafeto/stafeto` on GitHub: "What stays on GitHub"). The text of the notes comes from `tools/release-notes.py`, which takes the summary of `docs/releases/<version>.md`. Push the tag when the release is published.
7. After the publication, cut the branch `release-0.N` at the tag (patch releases come from it), and add the line `0.N 1` to `packages/published-serial.txt` in a request of its own (the format is `<series> <serial>`). If the ABI will move, raise `main` to `0.(N+1).0-pre.0` as "Series and ABI" says.
8. The public image: ask the owner whether a new AMI is wanted, and then build, register and check it as in "The public AWS image (AMI)", with the data volume and without it (`--no-data-volume`), make it public and close the previous public image.

The weekly signature of every supported series with an anchor is the job of launchd on the same Mac, a LaunchAgent of the owner's user (`docs/release-local.md`, "The weekly signature"): `resign` signs the index the host serves again with a new serial and a new term, and the index lives 30 days. A series with no anchor, as on a new Mac, is seeded from the files the package host serves (`stafeto-sign seed`), which works for the series 0.8 and later.

## No path of the build machine

No release file may name a directory of the machine that built it. The builds give the tree, the registry of crates and the toolchain fixed names (`tools/build_paths.py`), and `tools/check-build-paths.py` fails on a file that holds the home folder, the tree, CARGO_HOME, RUSTUP_HOME or the temporary folder of the machine it runs on, or a path of their shape from any machine. `release-build` runs it over `target/stafeto-release` (the machine that built knows its own paths), `aws-layered-check --stage-disks` over the disks of EC2 it adds there, and `release-pack` over `target/dist`. By hand: `python3 tools/check-build-paths.py target/dist`.

The check unpacks tar archives and compressed files. In the source archives it searches our files for the paths of the machine and only reads the names inside the archives of sources (upstream code holds paths of its own authors' machines). It reads bytes as they lie, as ASCII and as UTF-16, so a path inside a compressed section of another format would pass.

The same commit built in two folders gives the same bytes. Compared on 31 December 2026: `openssl.o`, `libcrypto.a`, `libssl.a`, `dropbear.o`, the programs `openssl` and `dropbear`, `netd`, `libc.so`, `stafeto.elf`, `stafeto.img`, and the 24 `.stpkg` files of `release-build`. The packages are equal up to their last page, which holds the signature of a key each build makes for itself. The archives of `release-pack` and the disks of EC2 were not compared.

## Before the tag

Do these in this order, and set no tag before every line holds. The version bump is a commit of its own, so the checks of the commit to be tagged come after it.

1. The version commit of step 1 above is on `main`, and every field of the notes `docs/releases/<version>.md` that stands in square brackets is filled (the AMI, the root of the public image, the host, the notices and sources). The words "not tagged yet" and "in preparation" are gone from the notes and from the README. The notes say which root the public AWS image has.
2. The state of the older series is what the notes and the README say on the day of the tag: the pages of the series, the dates of the indexes, and the series that "Support of series" has dropped.
3. `packages/host.txt` has the host the images are to name.
4. A tag requires a green complete GitHub run on the tagged commit. Meanwhile the Mac runs the timing boots, timing probes, heavy probes and solo probes. After a small fix, the affected steps run first; the complete run follows. `cargo xtask hvf` passes on the commit to be tagged ([ci.md](ci.md), "HVF").
5. `README.md`, `docs/status.md` and the notes say what `main` is. The host tests in `xtask/src/release_docs.rs` hold what a machine can hold (`cargo test -p xtask release_docs`): the kernel size and the number of system calls against the tree, the commands and links the documents quote, the table of the documents and the map of directories of the README, and the wording of real time and of speed. The reader checks the rest by hand: every measurement with its machine and date against its report, the list of what the release contains against `git log --first-parent --oneline v<previous>..HEAD`, the list of known problems against the open issues of the milestone, and the support of series. `cargo test -p xtask limits_doc` passes: the numbers of `docs/layers.md` and `docs/data.md` are the constants of the code.
6. The dry run below has passed.
7. The documentation of the site (https://stafeto.org/docs/) is written from this tree. In the repository of the site, `tools/docs-sources.py` lists the pages whose source files changed since the last release; those pages are brought up to date, `docs_version` in its `config.toml` is set to the new version, and the site is deployed after the release files are on the host.

## The dry run

The dry run makes a throwaway root and release key in a temporary directory, signs a demonstration repository, signs it again, shows that a changed index is refused, and deletes the directory:

    tools/sign/stafeto-sign --dry-run resign
    tools/sign/stafeto-sign --dry-run release v0.8.0

The first prints `resign <series> serial 2 ...` and ends with "refused a changed copy of it". The second prints the commands a release would run and runs none of them. Set no tag before both have passed.

## What stays on GitHub

- The release of `stafeto/stafeto` carries the notes and the archives of step 6 beside the copies on the package host.
- The index of the series 0.7 stays on the pages of GitHub (`stafeto/packages`, the branch `gh-pages`). That series is out of support, so the weekly job signs it no more ("Support of series"), and `pkg update` of the images of 0.7.0 fails once its last signature has run out.
- The images of the series 0.8 and later name the host of `packages/host.txt`, so they do not depend on the pages of GitHub.

## The chain of GitHub Actions

The three sections that follow describe the earlier chain: a tag started `release.yml`, which built everything on clean machines and left draft releases, and publishing the release of `stafeto/stafeto` started `publish-packages.yml`. They are accurate for the workflows as they are in the tree and apply to a release made on that chain; the tests of `xtask/src/workflows.rs` hold their text. The sections from "What the release holds" on are common to both chains unless they say a workflow, a secret or an environment, which belong to the earlier one.

## How a release goes with GitHub Actions

1. Set the version in one place: `version` under `[workspace.package]` in the
   root `Cargo.toml`. `uname -r` of the shell, the kernel crate and the file
   names of the archives take it from there. Run `cargo update --workspace`
   to refresh `Cargo.lock`. For a version without a suffix run
   `cargo xtask abi --freeze` too (see "Series and ABI").
2. Merge the change to `main` and wait for a green `ci`.
3. Tag the merge commit and push the tag:

       git tag -a v0.3.0 -m "stafeto 0.3.0"
       git push origin v0.3.0

4. `release.yml` runs four jobs.
   - `ci`: the groups of `ci` on the tagged commit, called with no secret.
   - `build`: no secret and no environment. It checks that the tag equals
     `v<version>`, runs `cargo xtask release-build` (the check of the ABI
     fingerprint, the packages carried from the signed index in the newest release
     of the series when it is published and built otherwise, both boot images, the kernel,
     the files of the Raspberry Pi 5 and the stage of `tools/dist.py`) and keeps the result for the next job. It may run for
     up to 120 minutes.
   - `sign`: a clean machine that builds `xtask` alone (with its crates as
     `Cargo.lock` pins them), in the environment `packages`. It holds the
     release key alone. Nothing from the build job reaches a shell of this
     job: `cargo xtask release-check` refuses every file that is not a file of a
     release before the key is written, the version is that of the checkout,
     and the serial of the index is that of the published index of the
     series plus one (1 for a new series), taken after the roots accepted its
     signature. It signs again
     the packages that the build signed with the development key
     (`cargo xtask pkg-sign`), puts the signed files into both boot images
     and the image of the Raspberry Pi 5 (`image-repack`), writes the index (`repo --from`), checks the result with
     the roots of the tree (`repo --check --official`) and packs the archives
     (`tools/dist.py pack`). The key is a file with mode 0600 in the runner's
     temporary directory, and a step that always runs removes it.
   - `draft`: in the environment `packages`, it holds the token of
     `stafeto/packages` alone. It makes the draft release `v<version>` in
     `stafeto/stafeto` and, for a version without a suffix, the draft release
     `v<version>-aarch64` in `stafeto/packages` with the new packages and their
     source archives. The carried packages are not copied: their entries point
     into the storage release they came from. A draft with that name that
     exists already stops the job.
5. Read the notes and the files. Trim the Roadmap if it is long. A version
   with a suffix (`0.3.0-pre.1`) makes a pre-release draft and no packages:
   the promise of a series (below) starts with `0.N.0`, and a pre-release may
   still change the ABI.
6. Publish the release of `stafeto/stafeto` (all its files live in `target/stafeto-release`, apart from the `target/release` of cargo). `publish-packages.yml` starts
   from the event: it checks the signed copy of the index in the release,
   checks every attachment of the draft storage release against that index,
   publishes the storage release, tries every address of the index, writes
   the index into the branch `gh-pages` of `stafeto/packages` with a serial
   above the one on the pages, and waits until the pages answer with the same
   bytes and `cargo xtask repo --check --official --remote` passes over the
   network. A release with a suffix, a pre-release and a release with no
   signed index are skipped with a line in the log.
   When no run appears after the publication (the event was lost), start it by
   hand: see "If the run does not start after a publication" below.

`cargo xtask dist` runs the same code on a developer machine with the
development key and writes the files to `target/dist/`.

## Before the tag with GitHub Actions

Do these in this order, and set no tag before every line holds. The version bump is a commit of its own, so the checks of the commit to be tagged come after it.

1. Set the version without its suffix in `Cargo.toml`, refresh `Cargo.lock` and run `cargo xtask abi --freeze` ("How a release goes", step 1). Fill every field of the notes `docs/releases/<version>.md` that says "at the tag" (the AMI, the archive of sources), and remove the words "not tagged yet" and "in preparation" from the notes and from the README. Decide the root of the public AWS image and write the choice in the notes.
2. Look at `series.txt` on the branch `gh-pages` of `stafeto/packages`: an old series that the rule of "Support of series" has not dropped yet (0.3 and 0.4 until the first weekly run after 14 and 16 December 2026) is taken out by hand when the notes say it is out of support, and the notes and the README say what is true on the day of the tag.
3. Merge the change to `main` and wait for a green `ci` on the merge commit that is to be tagged (the groups of `.github/workflows/ci.yml`). `cargo xtask hvf` passes on that commit on a Mac with Apple silicon ([ci.md](ci.md), "HVF").
4. `README.md`, `docs/status.md` and the notes say what `main` is. The host tests in `xtask/src/release_docs.rs` hold what a machine can hold (`cargo test -p xtask release_docs`, in the group `host` of `ci`): the kernel size and the number of system calls against the tree, the commands and links the documents quote, the table of the documents and the map of directories of the README, and the wording of real time and of speed. The reader checks the rest by hand: every measurement with its machine and date against its report, the list of what the release contains against `git log --first-parent --oneline v<previous>..HEAD`, the list of known problems against the open issues of the milestone, and the support of series. `cargo test -p xtask limits_doc` passes: the numbers of `docs/layers.md` and `docs/data.md` are the constants of the code.
5. The dry run below has passed.
6. Set the tag. After the run publishes the release: cut the branch `release-0.N` at the tag (patch releases come from it), and add the line `0.N 1` to `packages/published-serial.txt` in a request of its own (the format is `<series> <serial>`; the missing line stopped the run of 0.6.1). If the ABI will move, raise `main` to `0.(N+1).0-pre.0` as "Series and ABI" says.
7. The public image: build, register and check it as in "The public AWS image (AMI)", with the data volume and without it (`--no-data-volume`), then make it public and close the previous public image.

## The dry run with GitHub Actions

Start `release.yml` by hand from `main`:

    gh workflow run release.yml --repo stafeto/stafeto --ref main

It runs the same four jobs with the real key and makes no draft. The files are
in the artifacts `release-input` and `release-signed` of the run for three days.
It proves the secrets, the environment, the signature, the carrying (from the
published index once there is one) and the content of the archives, and leaves
nothing public. Set no tag before a dry run has passed.

## What the release holds

| File | Content |
| --- | --- |
| `stafeto-<version>-aarch64-virt-base.tar.xz` | `Image`, `boot-base.img`, `run.sh`, `README.md`, `LICENSES/` (the notices of the system and, in `LICENSES/packages/<name>/`, those of the packages of the image) |
| `stafeto-<version>-aarch64-virt-full.tar.xz` | the same with `boot-full.img` and `run.sh` that starts the machine with 1024M |
| `stafeto-<version>-pi5.tar.xz` | for a Raspberry Pi 5: `stafeto-kernel.img`, `stafeto-initrd.img`, `stafeto-cmdline.txt`, `tryboot.txt`, `README.md`, the notices of the Ethernet driver and of the RP1 service, `LICENSES/`; the firmware of the board is no part of it (docs/pi5-boot.md) |
| `stafeto-<version>-kernel.tar.xz` | the kernel `Image` and `kernel.elf` with symbols |
| `stafeto-<version>-build-kit.tar.xz` | [C and Rust build kit](build-kit.md), including the sysroot and `stafeto-cc` |
| `stafeto-<version>-gpl-sources.tar.xz` | the original source archives of the GPL packages of the images and of the packages linked into them (URL and SHA-256 from `packages/*.toml`), the stafeto tree at the release commit with `tools/build-*.py`, the patches and compat files, and relibc at its pin (tag `pin-<commit>`) |
| `stafeto-<version>-sbom.spdx.json` | SPDX 2.3: name, version, licence, URL and SHA-256 of stafeto, relibc and every package of the images and of what is linked into them; a package that has a file in the index carries the SHA-256 of its signed `.stpkg` as a second checksum |
| `stafeto-<version>-INDEX`, `stafeto-<version>-INDEX.sig` | the signed index of the packages on the day of the release |
| `SHA256SUMS` | SHA-256 of every file above |

The archive of the shell image `aarch64-virt` is not part of a release any
longer: the base image has the same shell and the package tool. The Linux guest
of the measurement never ships; `tools/dist.py` stops the release if a file of
it is in an archive.

`run.sh` starts QEMU with the screen (`virtio-gpu`), the keyboard, the
network, the entropy device and the disk `store.img` (512 MiB, sparse, made at
the first run). `--hvf`, `--cpus N`, `--memory SIZE`, `--nographic`,
`--fresh-store` and `--print` (the command, one argument per line) are its
keys. The full image refuses less than 1024M: on 512M its container leaves
init 15 837 free pages, under the 16 384 the images keep. A test of `xtask`
compares `run.sh --print` of both archives with the command that `xtask`
builds for the image.

`LICENSES/relibc-THIRD-PARTY-NOTICES` holds the licence texts of relibc and
of every crate from crates.io that a binary the workspace builds for the
target links. `tools/check-licenses.py` writes it; `--verify`, which
`tools/dist.py stage` runs, fails when the file misses one of those crates.
`cargo xtask dist-licenses` checks that the archives carry the notices of the
packages of their images and no others, and that the notices of F-Stack are
only in the packages `f-stack` and `nginx-fast`. The kernel archive, the base archive and
`boot-base.img` carry none of them, and neither does the full image built
without F-Stack (`cargo xtask image full --without f-stack`).

The notes come from `tools/release-notes.py`: the summary written for the
version in `docs/releases/<version>.md` (a short introduction when there is
none), the table of files and a link to the changes since the previous `v*`
tag. When a package under the FreeType Licence (FTL) is in the tree, the notes
also carry the credit line its record names (`ports/freetype/CREDIT.txt`: the
FTL asks a distribution to say that the software is based in part on the work
of the FreeType Team). Write the summary before tagging: what the release
brings, how to try it, its limits.

### Rebuild relibc offline

Verify `stafeto-<version>-gpl-sources.tar.xz` against the release `SHA256SUMS` before unpacking it. Inside the resulting directory unpack `stafeto-<version>.tar` and enter `stafeto-<version>/`. Keep the adjacent `relibc-pin-*.tar` intact: its Git archive header carries the full commit ID. The script checks that ID against its pin; the outer checksum covers the bytes.

Prepare Python 3.12 or newer, Git, LLVM, Bash, Make, rustup with `nightly-2026-05-24` and `rust-src`, and `cbindgen` 0.29.4 at `target/tools/bin/cbindgen` before going offline. The fork includes its vendored dependencies. Run:

```sh
python3 tools/build-relibc.py --source-archive ../relibc-pin-*.tar
```

The script unpacks a temporary tree and writes headers and libraries to `target/relibc-offline/sysroot`. This local rebuild leaves the regular CI and release sysroot untouched.

## Series and ABI

The series is `major.minor` of the version. The packages of a series run on
every system of that series, so `packages/abi.txt` holds the fingerprint of
what a package can see: the names `libc.so` exports, the layouts and constants
of its headers, the constants of the loader, the versions of the protocols
of the POSIX layer, and the numbers and records of the kernel and of those
protocols. `cargo xtask abi --check` runs in the job `pkg` of `ci`
and in `release-build`; from series 0.10 on it also compares the layouts and
constants of the headers with those of musl 1.2.5 for aarch64
(`docs/packages.md`). Its file has the state `open` (the series is not
published: a difference is printed) or `frozen` (a difference fails the check
and asks for a new minor version). `cargo xtask abi --freeze` sets `frozen`
in the request that sets the version of a release without a suffix, and
`release-build` wants a frozen file of the series of the version for such a
release. After `0.N.0` a change that moves the fingerprint raises `main` to
`0.(N+1).0-pre.0` in the same request; a patch release `0.N.P` comes from a
branch `release-0.N` cut at the tag. An update of packages (below) for a series
that `main` has left is cut from that branch too: the change of the package goes
there in a request of its own, with the workflow files and `tools/pages.py` when
they differ from `main`, and the tag is set on the commit of the branch. The
environment `packages` lets in the tag `v0.N-pkgs.<k>` as it lets in `v0.N.P`.

The line `<series> <serial>` in `packages/published-serial.txt` records that a
series is published and the serial of its index at that time. `release-build`
carries from the pages when the line is there, builds everything new when
neither the line nor the pages know the series, and stops when the pages list
a series the file does not record. Add the line in the request after the first
publication of a series.

## Support of series

A series is supported while its index gets the weekly signature (below). The rule, as
`supported` in `tools/pages.py` has it:

- The newest series of `series.txt` is always supported.
- An older series is supported until 30 days after its successor (the next series of the list)
  opened, that is after the earliest final release of the successor (`v<successor>.<patch>`, no
  draft, no pre-release) was published. A new series therefore never cuts the window of
  another short. When that date is not known the older series stays: one signature too many is
  the safer error.
- The minor version is raised by the goal of a release (the close of a subproject, a part of
  the roadmap), as in "Versions". A change of the ABI that no goal needs stays in
  `0.N.0-pre.K` while the series is `open`; the series is frozen at `0.N.0` and not before.

The signer on the Mac applies the same rule to the series it holds an anchor for, with the dates of the
tags (`docs/release-local.md`, "The weekly signature"). For the pages of GitHub the weekly job applies
it: `tools/pages.py weekly` signs the supported series, writes
`series.txt` again without the others, in numeric order (0.9 before 0.10), and names them in
the message of its commit (`resign 0.5: serial 16, 0.6: serial 17; out of support: 0.3, 0.4`).
The list of revocations still goes into every series directory on the pages, the ones out of
support too; only the signature of their index stops, so the index runs out 30 days after its
last signature. The files of such a series and its storage releases stay. `publish` refuses
the packages of a series outside the supported set, with the line "the series N is out of
support". A series that is to leave at once is taken out of `series.txt` by hand on the branch
`gh-pages` (the job never adds it again).

## Packages-only updates

A package of a published series can change without a new version of the system:
a security fix of nginx, a rebuild after a revoked key. The packages-only path
runs the same signing pipeline as a release and publishes the changed packages
under the index of the series, raising its serial. No image, kernel or archive
of the system is made. The tag is `v<series>-pkgs.<k>` (`v0.5-pkgs.1`), where `k`
counts the updates of the series from 1; the serial of the index is not in the
name, because the weekly signature raises it every Monday and the serial taken
at signing is the one that counts.

An update is also an anchor: the release `v<series>-pkgs.<k>` in
`stafeto/stafeto` carries a signed copy of the new index
(`stafeto-<series>-pkgs.<k>-INDEX` and `.sig`), and the records of the series
come from the copy with the highest serial among the releases `v<series>.<patch>`
and `v<series>-pkgs.<k>`. The next build, the publication and the weekly
signature all follow it.

### How to cut one

1. Merge the change of the package (its `packages/<name>.toml`, its port or its
   script) to `main` and wait for a green `ci`. When `main` has moved to the next
   series (`abi.txt` says `series 0.6`), the change goes to the branch
   `release-0.N` of the series in a request of its own and the tag is set on the
   commit of that branch (see "Series and ABI").
2. Write the notes `docs/releases/<series>-pkgs.<k>.md` in the same request or in
   one before the tag (format below). `release-build` stops without the file.
3. Run the dry run (below) on the commit and read its summary: the list of the
   packages carried and built must be the packages the update is meant to
   change. A list that holds more means that the tools drifted or that a recipe
   changed by accident: find the cause before the tag.
4. Set the annotated tag on that commit and push it:

       git tag -a v0.5-pkgs.1 -m "stafeto 0.5 packages update 1"
       git push origin v0.5-pkgs.1

5. `packages-update.yml` runs four jobs with the boundaries of `release.yml`.
   - `ci`: the groups of `ci` on the tagged commit, called with no secret.
   - `build`: no secret and no environment. It runs
     `cargo xtask release-build --packages-only --tag <tag> --previous anchor/<series>`.
     Before any package is built it checks that the tag has the form
     `v<major>.<minor>-pkgs.<k>` (`k` from 1, no leading zero), that its series is
     the series of the version in `Cargo.toml` at the commit, that the notes file
     exists, and that `cargo xtask abi --check --release` passes (a frozen
     `packages/abi.txt` of the series; any change of the fingerprint fails the
     build, whatever suffix the version has). The packages are carried from the
     newest anchor of the series when their `recipe` is that of its index and
     built otherwise; the `release` of a rebuilt package is that of the anchor plus
     one for the same version and 1 for a new version. Then the refusals below
     apply. The step summary lists each package as carried or built.
   - `sign`: the clean machine of `release.yml`, holding the release key alone.
     `cargo xtask release-check --packages-only --tag <tag>` refuses every file
     of the artifact except `pkg/` with package files, `src/` and `carried.txt`
     before the key is written. It signs the packages again
     (`pkg-sign`), writes the index (`repo --from --official --serial-after
     https://stafeto.github.io/packages/<series>/aarch64 --storage`: the serial is that of the index on the pages plus
     one), removes the key, checks the repository with the roots of the tree
     (`repo --check --official`) and packs the files (`release-pack
     --packages-only`).
   - `draft`: the token of `stafeto/packages` alone. It stops when
     `stafeto/stafeto` holds any draft of the series (`v<series>.<patch>` or
     `v<series>-pkgs.<k>`) or any release named like the tag, and when
     `stafeto/packages` has a release `v<series>-pkgs.<k>-aarch64`. Then it makes
     the draft release `v<series>-pkgs.<k>` in `stafeto/stafeto` (`--latest=false`,
     so that the latest release of the repository stays the release of the system)
     and the draft storage release `v<series>-pkgs.<k>-aarch64` in
     `stafeto/packages` with the new packages and their source archives. A carried
     package is not copied: its entry points into the storage release it came from.
6. Read the notes and the files of the draft and publish the release
   `v<series>-pkgs.<k>` of `stafeto/stafeto`. That is the approval.
   `publish-packages.yml` starts as for a release of the system: it checks the
   signed copy of the index, checks every attachment of the draft storage release
   against it, publishes the storage release, tries every address, writes the
   index into the pages with a serial above the one there and writes
   `<series>/aarch64/anchor`. A run of the same workflow on the tag `v*-pkgs.*` is
   covered by the ruleset "release tags" and by the environment `packages` as a
   tag of a release is.
7. On the devices of the series `pkg update` takes the new index and `pkg upgrade`
   replaces the packages whose file changed.

`release.yml` does not start on a tag `v*-pkgs.*`, and the notes of a release of
the system link to the changes since the previous tag that is not one of them.

### The dry run

    gh workflow run packages-update.yml --repo stafeto/stafeto --ref <branch>

The workflow file has to be on `main` for GitHub to accept the dispatch; `--ref`
names the commit whose code runs, which can be the branch of a request or
`release-0.N`. The input `series` (`-f series=0.5`) may name the series of the
commit's version and defaults to it. The run does `ci` and `build` as for a tag,
then the job `trial`, which has no environment and no secret: it signs with the
development key (`pkg-sign --dir`), writes the index with the serial of the pages
plus one and the storage name `v<series>-pkgs.trial-aarch64`
(`repo --from --serial-after`), checks it with the development root and the roots
of the tree (`repo --check --with-official`: carried packages carry the release
key), packs the files and the notes (`release-pack --packages-only --trial`,
`tools/release-notes.py --packages`). The files are in the artifacts
`packages-input` and `packages-trial` for three days, the notes and the list of
carried and built packages are in the summary of the run, and nothing is public.
It proves the carrying, the refusals, the ABI check, the tag-less steps of the
pipeline and the shape of the notes; the real key is proved by the dry run of
`release.yml`. Set no tag before a dry run of the same commit has built the
packages the update is meant to change.

### What an update refuses

Each refusal is one line of `release-build`, and nothing is written.

- No package is built: there is nothing to update.
- A package of kind `base` would be built. Base packages are in both images and
  `pkg` does not replace a package of the image; such a rebuild is almost always a
  drift of the tools (`tool clang`, `pin relibc`), and its place is a release of the
  system.
- A package that is not in the index would be built (a new package) or a package of
  the index has no description any more (a package leaves). Adding and removing
  packages of a series is the work of a release of the system.
- The version of a rebuilt package is lower than that of the index (both made of
  numbers and dots). A package of a series goes forward only: a bad update is
  corrected by a new update with a higher `release` or a new version.
- A carried package that has programs names another relibc than the pin of the
  tree: a package is linked with the relibc of its series.

A package rebuilt because its key was revoked (`built <name> -N (key revoked)` in the
summary) is allowed: it is how a revocation reaches the packages without a release.

### Numbers and names

| What | Value |
| --- | --- |
| Tag, draft release in `stafeto/stafeto` | `v<series>-pkgs.<k>` |
| Storage release in `stafeto/packages` | `v<series>-pkgs.<k>-aarch64` |
| Files of the release | `stafeto-<series>-pkgs.<k>-INDEX`, `stafeto-<series>-pkgs.<k>-INDEX.sig`, `stafeto-<series>-pkgs.<k>-sbom.spdx.json`, `SHA256SUMS` |
| Serial of the index | the serial on the pages plus one, taken at signing; at publication `max(pages + 1, serial of the copy)` |
| Anchor of the series | the copy with the highest serial among the releases of the series |
| Notes | `docs/releases/<series>-pkgs.<k>.md` |

The SBOM lists every package of the new index (carried and built), each with the
SHA-256 of its `.stpkg` as a second checksum. The source archives of the new GPL
packages are in the storage release and named by their entries. The files of the
dry run use the name `<series>-pkgs.trial`.

### The notes

`tools/release-notes.py --packages <series>-pkgs.<k> <tag> <previous tag> <new index>
<previous index>` writes the notes: the text of `docs/releases/<series>-pkgs.<k>.md`,
the table of the packages whose entry changed between the copy of the previous
anchor and the new copy (name, `version-release` before and after, storage
release), the table of the files and the link to the changes since the previous
tag. Write the text so:

    The update 1 of the packages of the series 0.5 closes <n> CVEs in <package> <version>.

    ## What it closes

    - CVE-0000-00000: one line about it.

    ## Who is affected

    Systems of the series that have the package on their disk. A system that
    boots the full image has the package in the image, and `pkg upgrade` does not
    replace a package of the image; it gets the fix with the next release of
    the system.

    ## How to get it

    Run `pkg update` and then `pkg upgrade`. `pkg update` fetches the new index and
    `pkg upgrade` replaces the packages whose file changed.

### What the owner approves at the first update

The tag of the first update is set on the word of the owner, after the dry run of
the commit has listed the expected packages. Publishing the draft of
`stafeto/stafeto` approves the files: the packages, their sources, the index with
the new serial, the notes. Two facts belong to the decision. A system that
boots a full image does not get an update of a package that the image holds, so
a fix for such a system comes with a release of the system (a patch release
`0.N.P` carries the new package from the anchor into its images). And an update
cannot be taken back: the index goes forward only.

## What the pages and the weekly signature do

`https://stafeto.github.io/packages/<series>/aarch64/` serves `INDEX`,
`INDEX.sig`, `revoked` and `revoked.sig`; the package files are in the storage
releases of `stafeto/packages` and the index names them by address.
`series.txt` lists the series that get a weekly signature. The pages only
deliver: whoever holds `PACKAGES_TOKEN` can write them. The records of a series
are those of the signed index that its newest release in `stafeto/stafeto`
carries (`stafeto-<version>-INDEX` and `.sig`; an update of packages is such a
release too): the one whose copy has the highest serial. The carrying of a build and
the weekly signature take them from there, with the roots accepting that
signature. An index lives 30 days, so a signature every Monday at 03:17 UTC
(`cargo xtask repo resign --anchor COPY`) keeps it valid for three weeks past a
missed run. The signing step refuses an index of the pages whose signature the
roots do not accept (its serial is the number the new one follows) or whose
records differ from the copy, so an old signed index laid into the pages is
not signed again, and it refuses to sign with a key that the list names. It
moves nothing but `serial` and `expires`. The job fails, and GitHub mails the
owner, when the certificate of the release key ends in under 35 days, when a
series of `series.txt` has no release that carries an index, or when the pages
cannot be read. The weekly job takes a series out of `series.txt` when the rule
("Support of series") ends its support: its index runs out 30 days after its last signature. A push to `main` that changes `keys/revoked` runs
the job at once, so the new list reaches every series.

### If the run does not start after a publication

A release is immutable, so it cannot be unpublished and published again to
fire the event. Start the workflow by hand for the tag, from `main`:

    gh workflow run publish-packages.yml --repo stafeto/stafeto --ref main -f tag=v<version>

The tag is `v<major>.<minor>.<patch>` or `v<major>.<minor>-pkgs.<k>`, with no
suffix; any other text stops the run. The job `gate` reads the release through
the API (`releases/tags/<tag>`) and takes from it what the event would have
carried: the release exists and is published (a draft is refused), it is no
pre-release, and its attachments hold `stafeto-<version>-INDEX` and `.sig`
(a release with none is refused). A release with a suffix is refused too. Then
the job `publish` does what it does for the event, with the same checks: the
signed copy of the index against the roots, the copy is the newest of its kind
in its series with a serial above the copies of the others (an older tag is
refused), every attachment of the draft storage release against the index, the
storage release published, every address tried, the index into the pages, and
the wait for the pages and `cargo xtask repo --check --official --remote`.

The run uses the tools, the roots, the certificate and the list of revocations
of `main`, as the weekly run does. The tagged commit is never checked out: a copy
signed in good time by a key revoked since is accepted, a stale list of
revocations is never written to the pages, and the certificate that signs is the
newest one. The version of the tree plays no part: the tag names the release.
The environment `packages` admits `main`, so a run from `main` gets the secrets.

Repeating the command is safe. When the file `<series>/aarch64/anchor` of the
pages already names the tag and the serial of its copy, the run ends green with
the line "the pages hold the index of <tag> ... already: nothing to do" and
writes nothing. A run that stopped half way (for example after the storage
release was published) is repeated the same way: publishing the storage release
again changes nothing.

GitHub switches off a schedule after 60 days without activity in a public
repository. A frozen schedule shows as an index that expires and a `pkg` that
says so in one line; start the workflow by hand (`workflow_dispatch`) to sign
again. The group `packages-pages` runs one job at a time and keeps one waiting
run: when a run for a release was cancelled by a later one, press "Re-run" on it.
Only tag runs of `release.yml` and `packages-update.yml` share the queue
`release-pipeline`, which keeps one waiting run: when a tag run was cancelled by
a later tag run, press "Re-run" on it. A manual run has a group of its own and
cannot cancel a tag run.

## Before the owner has set anything up

The workflows are safe to merge at any time. `publish-packages.yml` has a job
`gate` with no secret that ends the run green with a line in the log when no
series is published or when the release has a suffix, is a pre-release or holds
no signed index. A pages site that cannot be reached, or one that lists no series
while `packages/published-serial.txt` records one, fails the gate: only the clean
answer "there is no such file" means that nothing is published. Once the gate
says go, an empty `RELEASE_SIGNING_KEY` or `PACKAGES_TOKEN` fails the run. `packages-token.yml` and
the dry run start by hand only. A test of `xtask` reads the text of the
workflows and fails when a secret is named outside its job, when a step of
the publishing job could run before the secrets are known, when an action is not
pinned by the full commit it was read at, or when this file stops asking the
owner for the rulesets below.

## Who may set a tag

The environment `packages` lets in any run on a tag `v*` and on `main`, and anyone
who may write to the repository can set a tag on a commit of their own branch with
a changed `release.yml`. Before any secret goes into the environment the owner makes
two rulesets and, when GitHub offers it, one setting. The first ruleset covers the tags `v*`: only the owner may create, change or delete them. The second covers `main`: it takes changes through a pull request, forbids force pushes and deletion, and restricts updates to the owner (the rule `update`), so that only the owner, or the coordinator acting as the owner, merges. Without that rule anyone who may write merges their own pull request and starts a run on `main` with the secrets. Both rulesets let the repository role "admin" (id `5`) bypass them and nobody else. That role covers every administrator of the repository and every owner of the organization, so the owner confirms that they are the only one:

    gh api 'repos/stafeto/stafeto/collaborators?permission=admin' --jq '.[].login'
    gh api 'orgs/stafeto/members?role=admin' --jq '.[].login'

    gh api -X POST repos/stafeto/stafeto/rulesets --input - <<'JSON'
    {"name": "release tags", "target": "tag", "enforcement": "active",
     "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
     "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
     "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]}
    JSON
    gh api -X POST repos/stafeto/stafeto/rulesets --input - <<'JSON'
    {"name": "main", "target": "branch", "enforcement": "active",
     "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
     "rules": [{"type": "update"}, {"type": "non_fast_forward"}, {"type": "deletion"},
       {"type": "pull_request", "parameters": {"required_approving_review_count": 0,
       "dismiss_stale_reviews_on_push": false, "require_code_owner_review": false,
       "require_last_push_approval": false, "required_review_thread_resolution": false}}],
     "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]}
    JSON

The setting is "Immutable releases" (repository settings, General, Releases): the files of a published release can no longer be replaced. The signed copy of the index in a release is the anchor of the records of its series, and a holder of the right to write could swap it; turn the setting on, if GitHub offers it, before the first release is published.

What the publication checks, with or without that setting: the copy of the index of the release follows the list of revocations of the tree, its series is the series of the tag, the tag is the newest published release of its kind in that series (by version for a release of the system, by counter for an update of packages), and the serial of the copy is above that of the copy of every other published release of the series. Those four rest on what `stafeto/stafeto` shows, and a holder of the right to write can change that (draft the newest release, then publish an older one), so the publication also keeps the version of the release it last published in `<series>/aarch64/release` on the pages, where only `PACKAGES_TOKEN` writes: a version below it is refused, and the same version only when the records of the copy are those on the pages. Every publication, of either kind, also writes `<series>/aarch64/anchor` with the tag and the serial of its copy, and a copy with a lower serial is refused, one with the same serial only for the same tag and the records of the pages; a release of the system keeps its version check besides. The weekly signature reads the same files and refuses an anchor older than them, and applies the series and serial checks to the copy it anchors on. Rolling a series back therefore takes both the right to write to `stafeto/stafeto` and the token of `stafeto/packages`. What the weekly signature still lacks is a judgment of the anchor by the list of revocations: a copy signed by a revoked key, swapped into the newest release while the setting is off and with the token also in the wrong hands, passes. That is the reason to turn the setting on.

The agents that work on the repository push branches and open pull requests, and the
coordinator creates tags only on the word of the owner. A leaked token of the owner's
account is out of this model.

## Keys

The root `stafeto-root-N` signs the certificates of the release keys and the
list of revocations, and nothing else. Its private file lives on two encrypted
removable disks, kept apart, and has never been on a machine with a network.
Its public file is `keys/stafeto-root-N.pub`, and `pkgfmt::OFFICIAL_ROOTS`
includes it into `pkg` and `pkgd`. A new root ships only with a new base
system.

The release key `stafeto-release-<year>` has a certificate for 396 days with
the purpose `packages`. The private file lives only in the secret
`RELEASE_SIGNING_KEY` of the environment `packages`; there is no other copy,
and a lost secret is cured with a new key and a new certificate. The tree has
`keys/stafeto-release-<year>.cert` (it carries the public key), and
`keys/revoked`, `revoked.sig`. Every `.pub` in `keys/` is a root, which a test
of `xtask` holds against `OFFICIAL_ROOTS`.
The workflows read the name of the key from the newest certificate in `keys/`.
Each year make a new key with the next year in its name; the old one lives
until its certificate ends, and the packages signed in time stay valid.

Make the keys at one session with the network off:

    cargo --offline xtask keys root stafeto-root-2 --dir /Volumes/ROOT-A
    cargo --offline xtask keys release stafeto-release-2026 --dir ~/.stafeto-release
    cargo --offline xtask keys certify --root /Volumes/ROOT-A/stafeto-root-2.key \
        --key ~/.stafeto-release/stafeto-release-2026.pub --purpose packages
    cargo --offline xtask keys revoke --root /Volumes/ROOT-A/stafeto-root-2.key --init --out ~/public-keys

Copy the root to the second disk and compare the copies with `cmp`. With the
network on again, put the key into the environment and remove the file:

    gh secret set RELEASE_SIGNING_KEY --repo stafeto/stafeto --env packages < ~/.stafeto-release/stafeto-release-2026.key
    rm -r ~/.stafeto-release

and send the public files (`.cert`, `revoked`, `revoked.sig`) in a
request to `keys/`.

**A leaked release key.** Make a new key and certificate offline. Run
`cargo xtask keys revoke --root R.key --key stafeto-release-2026 --since <time>`
with a time a little before the leak (`--since start` when the time is
unknown: every signature of the key falls). Commit the public files and the new
`keys/revoked`, set the new secret. The push of the list runs the signature of
every series with the new key; the records stay those of the signed copy in the
release, which the old key signed in good time, so the series is not locked.
Packages signed after `since` are refused by `pkg`, and the next patch release
builds them again: carrying does not take a package whose key is revoked, and
it takes the other records from the same copy.

**Changing the root.** The root changes only with a new base system: new
`keys/stafeto-root-N.pub`, a new `OFFICIAL_ROOTS`, and a new series.

## The environment and the secrets

The environment `packages` of `stafeto/stafeto` has the deployment rule "`main`
and tags `v*`". The two secrets live there, and the repository has none at its
own level, so a branch of an agent cannot read them. `PACKAGES_TOKEN` is a
fine-grained token for `stafeto/packages` alone with Contents: Read and write,
valid for one year. Make the environment:

    gh api -X PUT repos/stafeto/stafeto/environments/packages -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api -X POST repos/stafeto/stafeto/environments/packages/deployment-branch-policies -f name=main -f type=branch
    gh api -X POST repos/stafeto/stafeto/environments/packages/deployment-branch-policies -f name='v*' -f type=tag

then `gh secret set PACKAGES_TOKEN --repo stafeto/stafeto --env packages`, and
start `packages-token.yml` by hand from `main`: it reads `stafeto/packages`,
makes a draft release there and deletes it, which proves the right to write
and publishes nothing. Renew the token before its year ends and run the check
again. A leaked token lets someone stop the service and nothing more: `pkg`
checks the signature of the index and the SHA-256 and size of each package.

## If the index has expired

The cause is one of three. The schedule was switched off (start
`publish-packages.yml` by hand). The certificate of the release key ended
(make a new key as above, then start the workflow). The token expired (make a
new one, set the secret, start the workflow). The weekly job writes a new
index whose serial is above the old one and whose records are the old ones.

## The limits of GitHub

A file of a release is at most 2 GiB, a repository of pages is advised to stay
under 1 GB, and the pages are served from a content delivery network that
answers a new index a minute or two after the push (the job waits up to ten
minutes). A schedule may start late. The runner `ubuntu-24.04-arm` of the
build gives 120 minutes at most for the job.

## The public AWS image (AMI)

The [Mac release](release-local.md) stages the gated root, the empty data volume and the root of
the [VPN image](vpn.md) with `cargo xtask aws-layered-check --stage-disks`. The pack step includes
`stafeto-<version>-aws-root.raw.xz`, `stafeto-<version>-aws-data.raw.xz` and
`stafeto-<version>-aws-vpn.raw.xz` in `SHA256SUMS`.

From 0.12.0 `cargo xtask aws release <version>` registers two images: `stafeto-<version>` and
`stafeto-vpn-<version>` (one root snapshot, NitroTPM, IMDSv2), with the same tags and the same
protection from `clean` and `sweep`. `--public` makes the main image public and leaves the VPN
image private: that one is published in a step of its own, after its checks
([Publishing the VPN image](#publishing-the-vpn-image)). `--image main` or `--image vpn` takes
one of the two; after a failure of the VPN image that left the main one registered, run again
with a fresh session and `--image vpn`. Each id is written as soon as the image exists, to
`target/aws/<S>/ami-release.txt` and `ami-vpn-release.txt`. When a later step fails, finish
that image as the message says, with no second upload.
The signer publishes the entire `dist` directory at `https://releases.stafeto.org/v<version>/`
and keeps a local copy. Rebuild older cached signing inputs that lack these files.
Account numbers, ids and addresses are never written in the notes, the repository or a
report: use placeholders (`<ami>`, `<snapshot>`, `<account>`) there. The tool prints its ids
redacted (`ami-...`); the real ids are in the files of the session under `target/aws/<session>/`,
which a `.gitignore`d `target/` keeps out of the tree.

The commands run with the profile `stafeto` in `eu-central-1` (the constants `PROFILE` and
`REGION` of `xtask/src/aws.rs`), and the cost of an image kept is the cost of its snapshots
(the root disk and the 2 GiB data image, a few cents a month; the budget is in the memory of
the owner's decisions, about 15 USD a month for everything).

### Publishing the image of a release

Use the release commit and a fresh numeric session. The examples use version 0.9.0.
The published 0.8.0 manifest lacks both disks. Registration stops on a missing entry.

1. **Credentials (manual).** `cargo xtask aws check` prints `credentials: ok`, whether EBS
   encryption by default is on (the direct EBS API path wants it off), the serial console,
   the dry run of `run-instances` and the project resources that exist. Stop on any other answer.
2. **Inspect.** `cargo xtask aws release 0.9.0 --session 9001 --dry-run` downloads the manifest
   and its disks from `https://releases.stafeto.org/v0.9.0/`. For an offline preview append
   `--from "$HOME/scratchpad/stafeto-release/v0.9.0/dist"`. The optional `--github` selects
   the GitHub Actions release explicitly. Sources never mix. Every disk must pass SHA-256
   before unpacking. Preview prints each planned AWS call, including each nonzero block,
   assuming an empty sweep and encryption by default off. It makes no AWS calls.
   The manifest establishes consistency with the selected release; verify the publisher separately.
3. **Register.** `cargo xtask aws release 0.9.0 --session <S>` registers `stafeto-0.9.0` with both snapshots through the direct EBS API (arm64, UEFI, ENA, IMDSv2, gp3 at `/dev/sda1` and `/dev/sdf`). The AMI and both snapshots carry `project=stafeto`, `session=<S>` and `version=0.9.0` from creation. Keep the journal and `target/aws/<S>/ami-release.txt`. The default is private. With explicit owner approval, `--public` grants public launch permission immediately after registration and availability. Use a private registration for the boot checks before manual publication.
4. **Boot check (manual in the sense that the operator reads the result).**
   `cargo xtask aws boot --try --ami <ami> --end "fast: nginx-fast on 8080" --serial 180
   --session <S>` launches a t4g.small with a key pair of the session, a group open to this
   host's address alone and a public address, and waits for the console line (with `--serial` the serial console is read live and the wait
   stops at the first of the serial console and the console output of the API that has the line; the
   API output lags by minutes and can miss it; `--timeout` counts from the start of the wait and
   covers the serial time). Then the steps of
   `tools/aws/try-check.sh`: `uname -r` is the release, the clock is right, `/data` mounts and
   keeps the host key over a stop and a start, nginx answers on 80 and 443, `nginx-fast` on 8080,
   SSH logs in, `pkg update` reports the series and a serial. Run `cargo xtask aws boot --ami
   <ami> --no-data-volume --end "<line>"` once too: the image then comes up with no data disk
   (`datafs: no disk`). Without `--try` the instance is terminated at the end of the command
   (`--stop` stops it and keeps its volume); a `--try` instance has a termination schedule at `expires`. Confirm termination with `sweep`.

   For 0.12.0 run the boot check on two generations of processor, since 0.12.0 is the first release
   whose programs read device registers with `ldar` (stafeto#1627): Graviton2 (`--type t4g.small`)
   and Graviton3 (`--type c7g.2xlarge`). On each the image boots, the network and the disks work
   (the steps above), and the console has no data abort of a driver and no kernel panic. Keep both
   consoles with the release report, and note there the packets and interrupts a second of the
   network and the read speed of the disk.
5. **Outgoing connections (manual in the sense that the operator reads the table).**
   `cargo xtask aws outbound-check --ami <ami> --session <S>` boots the image as a try-out (t4g.small,
   IMDSv2, no instance role), logs in over SSH and, after the boot, after a reboot and after a stop and a start, runs on the guest:
   `getaddrinfo` (through curl's resolve step) and busybox `nslookup` for 24 real names of two to five labels
   (an answer of `0.0.0.0`, a loopback address or the guest's own address fails), an HTTPS request to each of them with the
   full certificate check (any HTTP status passes, since it proves DNS, TCP and TLS), the clock against the `Date` header of an HTTPS answer
   (within 2 s; the try-out group lets only HTTPS and DNS out, so NTP is not tried) and `doas pkg update`.
   It prints a table of PASS and FAIL lines (addresses and ids redacted), writes it to `target/aws/<S>/outbound-summary.txt`,
   cleans the session with the image kept and exits with an error on any FAIL. A public image needs a clean table.
   Read the console once after a reboot and once after a stop and a start of one instance of the image
   (`aws ec2 get-console-output --latest`): the loader's line `efi-loader: start N in a row` must show a
   number above 1 when the start before it was less than 10 minutes earlier, which says that the
   firmware of EC2 keeps the count (docs/debugging.md, "Starts in a row"). No command of the tool
   does this yet.
6. **Remove the test machines.** `cargo xtask aws clean --session <S> --keep-image` terminates the
   instances and deletes the volumes, the key pair and the group, and keeps the image and its
   snapshots. Versioned resources stay protected during ordinary cleanup.
7. **Make a private image public after owner approval.** Check that the account does not block public images
   (`aws ec2 get-image-block-public-access-state`; lifting a block is the owner's decision),
   then `aws ec2 modify-image-attribute --image-id <ami> --launch-permission
   "Add=[{Group=all}]"` (this command and the one before it were written from knowledge of the
   AWS CLI and not checked against its current documentation: read that first). The snapshots stay private: an image is launchable by anyone while its
   snapshots are the owner's.
8. **Check from another account (manual; the tool has no second-account view).** With the
   profile of a second account `aws ec2 describe-images --image-ids <ami>` in the same Region
   must answer with the image (name, `arm64`, `uefi`), and `aws ec2 run-instances --dry-run`
   with it must answer `DryRunOperation`. When no second account is at hand, say so in the
   report and read `aws ec2 describe-image-attribute --attribute launchPermission` of the owner
   account (`Group: all`); that shows the setting, and the view of a stranger stays unchecked.
9. **Put the number into the notes (manual).** `docs/releases/<version>.md` gets the AMI (public,
   name, arm64, UEFI, Region) as in the notes of 0.6.1 on the `release-0.N` branch and on
   `main`, and the text of the GitHub release gets the same line. The first draft was written
   before the image existed, so edit the draft (`gh release edit`) before it is published.
10. **Attach the disk image (manual).** Compress the root disk: `target/aws/<S>/disk.raw` when
   the session built it, or the file given to `aws image --disk FILE` (then the session
   directory holds no `disk.raw`). `xz -9 -k <disk>`, name it `stafeto-<version>-aws-disk.raw.xz`, write
   its SHA-256 beside it (`stafeto-<version>-aws-disk.raw.xz.sha256`) and upload both
   (`gh release upload v<version> ... -R stafeto/stafeto`) to the draft before it is published.
   A disk of an image for its maker alone is never attached: the debug image
   (`aws image --otel`) and an image built with `--no-watchdog` carry a mark. `aws image`
   names them `stafeto-debug-otel-S` and `stafeto-no-watchdog-S`, and `aws release` and the
   staging of the disks refuse them. This step is manual, so check the disk before
   compressing it; the command must print nothing:
   `LC_ALL=C grep -a -o -m1 -e stafeto-debug-otel -e stafeto-debug-no-watchdog <disk>`.
   The file is not in `SHA256SUMS`, which `release-check` writes from the archives of the
   job; publish the checksum file beside it. A reader who registers the image themselves
   unpacks it with `xz -d` and uses `cargo xtask aws image --disk FILE` (which makes the data
   volume too) or the `register-image` block of the 0.4.0 notes. The releases 0.5.1 to 0.6.1
   did not attach it; this step restores it.

### Publishing the VPN image

The boot check of the main image logs in over SSH, which this image does not have. Its steps
take the place of 4 to 7 above; steps 1 to 3 are the same, and steps 8 and 9 apply to it too.

4. **Boot check (manual).** Write the user data to `peers.txt` (the public key of a client made
   for this check, address `10.8.0.2`) and run `cargo xtask aws boot --ami <ami> --try --session
   <S> --lifetime-hours 3 --user-data peers.txt --end "wgd: ready" --timeout 900`. The console
   shows `vpn: the server key comes from the TPM of this instance`, `vpn: user data read, 1
   peers` and the public key.
5. **The tunnel (manual).** Open UDP 51820 of the group of the try-out to your own address
   (`aws ec2 authorize-security-group-ingress`). With a real client, a phone if there is one,
   send all traffic through the tunnel: a name resolves, an HTTPS page opens and shows the
   address of the instance, no IPv6 traffic goes around the tunnel, and
   `http://169.254.169.254/` gives no answer. The group of a try-out lets the instance send
   HTTPS and DNS only, so try no other port. Then reboot, and stop and start: the public key
   stays and the client comes back. A second instance from the same image has another key.
   Save the console after each of these and search it for the client's key, its two addresses
   and a destination it visited: none is there.
6. **No write to the disk (manual).** After the last stop wait 10 minutes and read
   `VolumeWriteOps` and `VolumeWriteBytes` of each root volume (`aws cloudwatch
   get-metric-statistics`, namespace `AWS/EBS`, period 60, statistic `Sum`): every value
   returned is 0, and `VolumeReadOps` is above 0, which shows that the metrics are there. A
   minute with no value is a gap: report it. Then `cargo xtask aws clean --session <S>
   --keep-image`.
7. **Make it public after owner approval.** Check the block of public images as in step 7
   above, then `cargo xtask aws release <version> --session <S> --image vpn --public --ami
   <ami>`. It checks that the id is the image `stafeto-vpn-<version>` of this account with the
   tag of the version, and changes its launch permission. Nothing is uploaded.

### Closing the previous image

Do it when the new image is public and checked, and the notes of the new release name it. The VPN image of the previous release is closed by the same
steps, once the VPN image of the new release is public; until then it stays.

1. **Take it off the public list (manual).** `aws ec2 modify-image-attribute --image-id
   <previous ami> --launch-permission "Remove=[{Group=all}]"`. A new launch from it by a stranger
   is no longer possible; instances that already run are not touched.
2. **Keep its snapshots (manual, the owner's rule).** The snapshots of a closed image stay
   (they are a few cents a month and the only copy of that image); do not run
   `aws ec2 delete-snapshot` on them. Do not deregister the image either, unless the owner
   says so: a deregistered image cannot be made public again, and its snapshots would have
   to be registered anew.
3. **Say it in the old notes (manual).** Put one line at the top of `docs/releases/<previous>.md`
   and of its GitHub release: the image is withdrawn on that date, with the reason and the AMI
   that replaces it (the form of the notes of 0.5.1: "The public AWS image of 0.5.1 was withdrawn on
   2026-11-20: ...").
4. **Keep the journals (manual).** The journal of the session of the previous image is the only
   place that says which snapshots belong to it; keep `target/aws/<S>/` of every released
   image, or write the placeholders of its snapshots in the report of the release.

An image whose nginx or other package has a known flaw that a later release fixed is closed in
the same way at once, as 0.5.1 was after 0.5.2.

### The cleanup check

`cargo xtask aws sweep` lists every resource tagged `project=stafeto`: instances, volumes,
snapshots, images, key pairs and groups, redacted, and exits with an error while any remains. The
public images and their snapshots carry that tag, so after a release the list holds exactly
them; read it, and check that the count of instances, volumes, key pairs and groups is 0 and the
rest are the images and snapshots of the open and the closed releases that you expect. A tagged
resource in no journal is listed and left alone by the tool, and has to be removed by hand
after the owner looks at it.

Both sweep and clean protect versioned images, public images, their backing snapshots and versioned snapshots. Only `clean --session <S> --override-released` bypasses release protection for the owning session. It can destroy a release. Require explicit approval and inspect every journal entry first. Sweep has no override.
List with `sweep` alone. Run it after every boot check as well: an instance of a `--try` session
is the one resource that bills by the hour.

### Cost notes

Every price is approximate and unverified by the tool (`xtask/src/aws.rs` says so beside the
constants). A t4g.small instance and a public IPv4 address bill by the hour while a test
machine runs; the data volume is 2 GiB of gp3 (about 0.19 USD a month for whoever launches the
image) and goes with the instance. `aws boot --try` prints the hourly and daily estimate
before the launch. The tool starts only `t4g.small` and `t4g.nano` (with credits `standard`; the burstable types alone take a credit specification) and
the `c6g.medium` of `aws bench`, at most four instances of the project at once. Every instance
ends at its `expires` tag by a timer of EventBridge Scheduler and terminates on a shutdown, and
every command starts with a sweep that refuses a new session while an instance is past its
`expires` (`--clean-stale` removes it first); [aws-bench.md](aws-bench.md) has the one-time setup of
the role and the permissions.

## Versions

SemVer 0.x. The minor number changes at the close of a subproject, and
`0.2.0` is the release that closes subproject 2 (POSIX and services). Before
it, builds carry `-pre.N` (`0.2.0-pre.1`, `0.2.0-pre.2`, ...). Inside 0.x
any minor release may change interfaces; a patch release (`0.2.1`) only
fixes defects.

## Images on layers

The images of the shell, the network, the games and the probes hold their packages as package files
(layers of the RAM file service) and keep the files of their table for the system. `boot-base.img`
holds the base packages and `boot-full.img` every package; both are built by `cargo xtask image
base|full [--without PACKAGE]` and are the images of the two archives that run (docs/packages.md,
"Images on layers"). The full image needs 1024M, which the `run.sh` of its archive passes.
