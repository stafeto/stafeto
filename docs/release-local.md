# Signing and publishing a release on the owner's Mac

From series 0.8 the release key lives on the owner's Mac, and the packages are served from a bucket
of Cloudflare R2 at `https://pkg.stafeto.org`. One program does the work, as the user who owns the
checkout: `tools/sign/stafeto-sign`. It builds from a clean `git worktree` of the tag, signs, checks,
uploads, and signs the indexes again every week. There is no other user, no mirror and no pinned
binary: agents and the owner share one account on purpose, and the key is a file of that account
(mode 0600) that no command prints.

| File | Purpose |
|---|---|
| `tools/sign/stafeto-sign` | `check`, `resign`, `seed <series>` and `release <tag>` |
| `tools/sign/stafeto-sign.conf.example` | the settings, copied to `~/.config/stafeto/sign.conf` |
| `tools/sign/org.stafeto.resign.plist` | the weekly job, a LaunchAgent of the owner's user |
| `tools/aws/package-host-cert.yaml`, `tools/aws/package-host.yaml` | the host on S3 and CloudFront as CloudFormation templates: an unused alternative, kept in the tree |

## The files of the signer

- `~/.config/stafeto/sign.conf`: the settings (`PKG_S3_ENDPOINT` is the one that must be set).
- `~/.config/stafeto/release-key`: the private release key (mode 0600), made in the key session below.
- `~/.config/cloudflare-agent/releases-r2`: the key of the host, two lines `AWS_ACCESS_KEY_ID=...` and
  `AWS_SECRET_ACCESS_KEY=...` (mode 0600). One key serves both buckets, `stafeto-packages` and
  `stafeto-releases`.
- `~/.local/state/stafeto-sign/`: the anchors, the lock and the log. The anchor of a series
  (`anchors/<series>/`) is the repository as last published: `INDEX`, `INDEX.sig`, `revoked`,
  `revoked.sig`, every package file and `src/` with the source archives. The next release carries
  packages and their source archives from it (`release-build --previous`), and the weekly job signs
  its `INDEX` again. A release replaces the anchor with the files it uploaded; the weekly job
  refreshes `revoked` and `revoked.sig` in it.
- `~/scratchpad/stafeto-release/<tag>/`: the worktree of the tag, the files of its build and its
  archives. `~/scratchpad/stafeto-release/resign/tree` is the worktree of `main` for the weekly job.

The signer passes the key of the host to `aws` through the environment of each call, with
`AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` set to `/dev/null`, so no profile is read, and
tells the CLI to compute checksums only when an operation requires them, which R2 needs.

## What the signer refuses

- A tag that is not `v<major>.<minor>.<patch>` with no suffix, one the checkout does not hold, one
  whose `Cargo.toml` names another version, and a worktree of the tag that has changes.
- An `INDEX` that names another series than the tag's, and a repository that
  `xtask repo --check --official` does not accept: both are tested before the first upload.
- A key file that group or others can read.
- For `resign`: an index whose records differ from the anchor's, whose signature the official roots
  do not accept, or whose serial would go back (`xtask repo resign`).
- A release uploads the package files first and `revoked`, `INDEX.sig` and `INDEX` last (the index
  files with `Cache-Control: max-age=300`), so a client never reads an index that names a file that is
  not there yet.

## The owner's part: the key session

Everything else is a command the coordinator runs. The owner makes the release key once a year, from
the root on the disk ROOT-A, with the network off. The name of the key carries its year of use; the
plan names it `stafeto-release-2027`.

1. Plug in ROOT-A and ROOT-B and open both. Check that `stafeto-root-1.key` is on each. If the
   disks are gone, a new key cannot be certified by `stafeto-root-1`; stop and ask for a decision on
   a new root (only images of 0.8.0 and later would accept it).
2. In a checkout of `main`, make the key, certify it with the root, and put the private file in
   place:

        cargo --offline xtask keys release stafeto-release-2027 --dir /tmp/stafeto-key
        cargo --offline xtask keys certify --root /Volumes/ROOT-A/stafeto-root-1.key \
            --key /tmp/stafeto-key/stafeto-release-2027.pub --purpose packages --out keys/stafeto-release-2027.cert
        cargo --offline xtask keys show keys/stafeto-release-2027.cert
        install -d -m 0700 ~/.config/stafeto
        install -m 0600 /tmp/stafeto-key/stafeto-release-2027.key ~/.config/stafeto/release-key

   `show` prints the key, the issuer, the purpose and the term (396 days from today unless `--days`
   says otherwise). The certificate is a public file.
3. Back up the private key on both disks, compare the copies, and delete the temporary directory:

        install -m 0600 ~/.config/stafeto/release-key /Volumes/ROOT-A/stafeto-release-2027.key
        install -m 0600 ~/.config/stafeto/release-key /Volumes/ROOT-B/stafeto-release-2027.key
        cmp ~/.config/stafeto/release-key /Volumes/ROOT-A/stafeto-release-2027.key
        cmp ~/.config/stafeto/release-key /Volumes/ROOT-B/stafeto-release-2027.key
        rm -r /tmp/stafeto-key

   Eject both disks and put them away. Turn the network on.
4. Optional, same session: a spare root `stafeto-root-2` on the disks
   (`cargo --offline xtask keys root stafeto-root-2 --dir /Volumes/ROOT-A`, copy to ROOT-B, `cmp`).
   Adding it to `OFFICIAL_ROOTS` is a change of the tree that goes through review, and only images
   built after it carry it.
5. Commit `keys/stafeto-release-2027.cert` in a branch and merge it into `main`. The signer takes the
   newest certificate of the tree it signs from, so a new year needs a new file there and no change of
   the script. It stops when the certificate would end within 35 days.

## The package host (Cloudflare R2)

The host is a bucket of Cloudflare R2 served at `https://pkg.stafeto.org`; the release archives go
to a second bucket, `stafeto-releases`. The setup is done; this is the record of it:

1. The account and the domain `stafeto.org`: two-factor authentication on the account, registrar lock
   on the domain, DNSSEC on the zone.
2. R2 activated, the bucket `stafeto-packages` with the location hint EEUR, the public `r2.dev`
   address off, and on the bucket, Settings, Custom Domains, `pkg.stafeto.org`.
3. The bucket `stafeto-releases`.
4. A token with the permission Object Read & Write on both buckets. Its Access Key ID and Secret Access
   Key are the two lines of `~/.config/cloudflare-agent/releases-r2`, and the host part of its S3
   address, `https://<account id>.r2.cloudflarestorage.com`, is `PKG_S3_ENDPOINT` of `sign.conf`.
   Change the token every year with the certificate.

Never log in with `wrangler` or `flarectl` to make these: their login is kept in the home directory.

The upload path is tested by the signer, and it is the first thing to run after any change of the
token or the settings:

    tools/sign/stafeto-sign check

It checks that the key file is private and holds both lines, uploads a small object to each bucket,
reads the one in `stafeto-packages` back from `https://pkg.stafeto.org`, and removes both. It prints
no key.

## The weekly signature

Every supported series with an anchor is signed again each Monday at 05:17, so that the index lives on
with a new serial and a new term (it lives 30 days). The rule is the one of `supported` in
`tools/pages.py` (`docs/release.md`, "Support of series"): the newest series, and each older one until
30 days after its successor opened. The signer reads the day of the opening from the tags of the
checkout, the earliest `v<successor>.<patch>`; GitHub holds no release for some series, and the tags
hold all of them. A series whose successor has no tag stays. For a series out of support the log says
`resign <series> left out: out of support since <date> (30 days after <successor> opened)`; its index
runs out by itself, the list of revocations still reaches it, and its anchor stays. When the rule
cannot be read (the tree of `main` lacks the step `supported`), every series is signed and the job
exits with 1. Install the program and the job as the owner's user:

    install -d ~/.local/libexec ~/.local/state/stafeto-sign
    install -m 0755 tools/sign/stafeto-sign ~/.local/libexec/stafeto-sign
    sed "s|__HOME__|$HOME|g" tools/sign/org.stafeto.resign.plist > ~/Library/LaunchAgents/org.stafeto.resign.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.stafeto.resign.plist

Run it by hand, and read the log:

    launchctl kickstart -k gui/$(id -u)/org.stafeto.resign
    tail -n 20 ~/.local/state/stafeto-sign/resign.log

A good week writes one line per series: `resign <series> serial <N> expires <date>`, or the line of a
series left out. A refused series
writes `resign <series> refused: <reason>` and the job exits with 1. Read the log once a week and
check the date of `expires`.

A series with no anchor (on a fresh Mac, for one) is seeded from the host; this works for the series 0.8 and later:

    tools/sign/stafeto-sign seed 0.9

It downloads `INDEX`, `INDEX.sig`, `revoked`, `revoked.sig`, the package files and the source archives
that the index names from `https://pkg.stafeto.org/<series>/aarch64`, runs `repo --check --official`
on them (the signature of the index and of the list, and the size and SHA-256 of every file the
index names) and only then makes them the anchor. Until a series has an anchor the job says
`no series holds an anchor`. Seed again to replace an anchor that lacks files. Only repositories
whose index names its files by relative paths (series 0.8 and later) are seeded.

## A release

1. Set the tag on the commit (`docs/release.md`, "How a release goes"). The checkout keeps the tag
   local until the files are signed.
2. Build, sign and upload:

        tools/sign/stafeto-sign release v0.8.0

   It makes a worktree of the tag under `~/scratchpad/stafeto-release/v0.8.0/tree`, runs
   `release-build` (the packages are carried from the anchor of the series when there is one), then
   `release-check`, `pkg-sign`, `image-repack` for both images and the image of the Raspberry Pi 5, `repo --from --official --relative
   --serial-after` and `repo --check --official`, makes the archives with `release-pack`, and uploads:
   the package files, then `revoked`, `INDEX.sig` and `INDEX`, then the archives into
   `s3://stafeto-releases/v0.8.0/`. The files of the build are kept in
   `~/scratchpad/stafeto-release/v0.8.0/input`; run the command again and the signer reuses that build
   of the same commit (`--rebuild` builds it again). The archives are also in
   `~/scratchpad/stafeto-release/v0.8.0/dist`.
3. When the index cache has run out (five minutes), check what clients will see:

        cargo xtask repo --check --official --remote https://pkg.stafeto.org/0.8/aarch64

The index names every file by a relative path, so the files can move to another host with the DNS
record alone; no signed record changes.

## The dry run

    tools/sign/stafeto-sign --dry-run resign
    tools/sign/stafeto-sign --dry-run release v0.8.0
    tools/sign/stafeto-sign --dry-run check

The dry run makes a throwaway root and release key in a temporary directory, signs a demonstration
repository, signs it again, shows that a changed index is refused, signs an older series a day before
the end of its support and leaves it out a day after, and deletes the directory. It
builds `xtask` from the checkout the script lives in. `release` prints the commands and runs none of
them, and `check` says what it would do. Set no tag before the first two have passed.

## Open points

- A client that fetches `INDEX` and `INDEX.sig` in the seconds between the two uploads can see a
  mismatch; it retries, and the cache hides most of it.
- The index of series before 0.8 names its files by full addresses; `pkg` reads both forms, and
  `xtask repo --check` accepts both.
- A source archive that a carried package names by an address keeps that address. One it names by a
  relative path is copied from the anchor into the build. The index holds no checksum of an archive.
