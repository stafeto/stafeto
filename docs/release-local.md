# Signing and publishing a release on the owner's Mac

From series 0.8 the release key lives on the owner's Mac, and the packages are served from a bucket
of Cloudflare R2 at `https://pkg.stafeto.org`. This page lists what the owner installs and runs, in
order. The design and the reasons are in the plan `tasks/2026-12-12-local-release-plan.md` of the
design notes. `<PKG_HOST>` is the host name the images carry (`pkg.stafeto.org`).

What is in the tree:

| File | Purpose |
|---|---|
| `tools/sign/make-signer.sh` | makes the hidden users `_stafetosign` and `_stafetobuild`, their directories and the mirror |
| `tools/sign/stafeto-sign` | the signer: `resign`, `release <tag>` and `check` |
| `tools/sign/sudoers.example` | the two sudo rules of the coordinator |
| `tools/sign/stafeto-build` | the builder: `xtask <ref>`, `release <tag>`, `pack <tag>` |
| `tools/sign/stafeto-sign.conf.example`, `stafeto-build.conf.example` | the settings of the two |
| `tools/sign/org.stafeto.resign.plist` | the weekly job of launchd |
| `tools/aws/package-host-cert.yaml`, `tools/aws/package-host.yaml` | the host on S3 and CloudFront as CloudFormation templates: an unused alternative, kept in the tree (the host is R2, step 5) |

Nothing here makes a key, a Cloudflare resource or an AWS resource by itself. Every command below is
run by the owner.

## What the model protects

Agents run as the owner's user (`sergey`). They have no general sudo. The owner adds
two narrow `NOPASSWD` rules for `sergey` (`tools/sign/sudoers.example`, installed with
`sudo visudo -f /etc/sudoers.d/stafeto`), one for each root-owned script and its hidden user, and none for `ALL`.
With them the coordinator agent runs the whole chain unattended: agents run only the two root-owned
scripts, as `_stafetosign` and `_stafetobuild`, and the key stays a file of `_stafetosign` that
`sergey` cannot read. The risk the owner accepts: code that is merged to `main` can be built and
signed by an agent, because the scripts sign what the mirror holds. Everything that touches the key
or what is signed stays out of reach of `sergey`:

- The release key is a file of `_stafetosign` (mode 0600, home 0700).
- The signer is a script and a settings file that root owns, and one `xtask` binary that root
  owns (the pin, below). The signer builds nothing and runs no cargo, no build script, no
  rustup, no Python of the tree. Its `PATH` is the system tools, and the AWS CLI is the official
  root-owned package in `/usr/local/bin` (the signer refuses a CLI, a file it resolves to or a
  directory above it that root does not own alone, so a Homebrew copy that `sergey` can change
  does not serve).
- The tree comes out of a git mirror that root owns (`/var/stafeto-mirror/stafeto.git`), as files
  that `xtask` reads. For the weekly signature the signer takes only `keys/` and the three files
  that mark a workspace; the certificate it signs with is a file of root in
  `/usr/local/etc/stafeto-sign.d`, and the list of revocations is checked against the official
  roots inside the pinned `xtask`.
- The release files are built by `_stafetobuild` from a clone of the mirror, in a home and with a
  toolchain that only that user can write, and left in `/var/stafeto-build/out/<tag>/input`. The
  signer signs nothing else: it refuses a file that another user owns or can write, and any link.
- The pinned `xtask` is copied to a private place before each run, and the copy is hashed against
  `XTASK_SHA256` of the settings. A changed file is refused.
- The signer takes the tree forward only: a commit that does not descend from the one it signed
  for last is refused.

`resign` signs the index the host serves again, with a new serial and a new term. It passes the
anchor of the series (the signed copy that the last release left in the signer's state) to
`xtask repo resign`, which refuses an index whose records differ from the anchor's, whose
signature the official roots do not accept, or whose serial would go back. The action is safe
without a person.

What stays with the owner: what he fetches into the mirror and what he pins. A diff of `xtask/`,
`lib/` and `Cargo.lock` read before each pin is the check; the build user cannot sign. A
`xtask` it built is only as good as the code it was built from.

## 1. Before anything: the disks and a dry run

1. Plug in ROOT-A and ROOT-B and open both. Check that `stafeto-root-1.key` is on each. If the
   disks are gone, a new key cannot be certified by `stafeto-root-1`; stop and ask for a decision on
   a new root (only images of 0.8.0 and later would accept it).
2. Run the dry run from a checkout of this tree. It makes a throwaway root and release key in a
   temporary directory, signs a demonstration repository, signs it again, shows that a changed
   index and a changed `xtask` are refused, and deletes the directory:

        tools/sign/stafeto-sign --dry-run resign
        tools/sign/stafeto-sign --dry-run release v0.8.0

   The first prints `resign <series> serial 2 ...` and ends with "a changed xtask is refused".
   The second prints the commands a release would run and runs none of them. The dry run builds
   `xtask` with the cargo of the owner's own account and uses it as the pin; the real signer never
   builds.

## 2. The users, the mirror and the programs

    tools/sign/make-signer.sh --print          # read the commands
    sudo tools/sign/make-signer.sh

The users have no password and no shell and are hidden. `_stafetosign` has the home
`/var/stafeto-sign` (`keys`, `state`, `work`, `log`, all 0700). `_stafetobuild` has
`/var/stafeto-build` (`work` is 0700, `out` is world-readable so that the signer can read it).
`/Users/Shared/stafeto-release` holds the signed files and the public copies of the anchors.

Install the programs and the settings (root owns all of them, nobody else may write them):

    sudo install -o root -g wheel -m 0755 tools/sign/stafeto-sign /usr/local/libexec/stafeto-sign
    sudo install -o root -g wheel -m 0755 tools/sign/stafeto-build /usr/local/libexec/stafeto-build
    sudo install -o root -g wheel -m 0644 tools/sign/stafeto-sign.conf.example /usr/local/etc/stafeto-sign.conf
    sudo install -o root -g wheel -m 0644 tools/sign/stafeto-build.conf.example /usr/local/etc/stafeto-build.conf
    sudoedit /usr/local/etc/stafeto-sign.conf     # PKG_HOST now, PKG_BUCKET and PKG_S3_ENDPOINT after step 5
    sudo install -d -o root -g wheel -m 0755 /usr/local/etc/stafeto

The owner's part of this step is three things: install the programs (above), copy the one key
file (step 5, after the bucket exists) and add two sudo rules. The rules let `sergey` start each program
as its own hidden user, with no password. Each rule names one root-owned program: `sergey` may run
only `stafeto-sign` as `_stafetosign` and only `stafeto-build` as `_stafetobuild`, with any arguments
the programs accept, and nothing else. The rules do not open the home of either user, so the key of
the release stays unreadable to `sergey`. Install the file `tools/sign/sudoers.example` (change the
user name if the agents run as another user):

    sudo install -o root -g wheel -m 0440 tools/sign/sudoers.example /etc/sudoers.d/stafeto
    sudo visudo -c

    sergey ALL=(_stafetosign) NOPASSWD: /usr/local/libexec/stafeto-sign
    sergey ALL=(_stafetobuild) NOPASSWD: /usr/local/libexec/stafeto-build

The AWS CLI: the signer needs the official installer package (`AWSCLIV2.pkg` of AWS), which puts a
root-owned `aws` in `/usr/local/bin`. The signer refuses Homebrew's `/opt/homebrew/bin/aws`.

The sudo rules of the coordinator (the name `sergey` is the user the agents run as; check it in the
file before saving):

    sudo visudo -f /etc/sudoers.d/stafeto

with the two lines of `tools/sign/sudoers.example`:

    sergey ALL=(_stafetosign) NOPASSWD: /usr/local/libexec/stafeto-sign
    sergey ALL=(_stafetobuild) NOPASSWD: /usr/local/libexec/stafeto-build

The coordinator then runs `sudo -n -u _stafetosign /usr/local/libexec/stafeto-sign check|resign|release <tag>`
and `sudo -n -u _stafetobuild /usr/local/libexec/stafeto-build release <tag>|pack <tag>|xtask <ref>`.

The toolchain of the build user (once, with the network on):

    sudo -u _stafetobuild -H sh -c 'curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none'

The build needs the host tools that `release-build` calls (Python 3, a C compiler, the rest the
build reports). Install any that macOS lacks under `/usr/local` as root and list the directory in
`BUILD_PATH_EXTRA` of `/usr/local/etc/stafeto-build.conf`; do not point it at Homebrew, which
`sergey` can write.

### The mirror

The tree reaches the two users only through the mirror, and root owns it. Root never runs git
against `/Users/sergey/stafeto`: the repository there has a `.git/config` that agents can write,
and git run as root over such a repository can execute what that file names. The owner makes a
bundle (a plain data file) as `sergey`, and root fetches from the bundle. Update the mirror after
you have read what changed (`git log` in your checkout since the last update; agents merge into
`main` there):

    git -C ~/stafeto bundle create /Users/Shared/stafeto-main.bundle main 'v*'
    git -C ~/stafeto bundle verify /Users/Shared/stafeto-main.bundle
    sudo git -C /var/stafeto-mirror/stafeto.git fetch --prune --no-tags \
        /Users/Shared/stafeto-main.bundle '+refs/heads/main:refs/heads/main' '+refs/tags/v*:refs/tags/v*'
    rm /Users/Shared/stafeto-main.bundle

The fetch copies
objects from a file and runs no code of the tree. The signer reads `refs/heads/main` of the mirror
for the weekly signature and the tag for a release.

## 3. The pinned xtask

The signer runs one `xtask` file, `/usr/local/libexec/stafeto-xtask`, that root owns. Build it from
the commit you trust, read what changed since the last pin, install it and record its hash:

    sudo -u _stafetobuild /usr/local/libexec/stafeto-build xtask refs/tags/v0.8.0
    git -C /var/stafeto-mirror/stafeto.git diff --stat <last pinned commit> v0.8.0 -- xtask lib Cargo.lock
    sudo install -o root -g wheel -m 0755 /var/stafeto-build/out/xtask-refs_tags_v0.8.0/xtask /usr/local/libexec/stafeto-xtask
    sudo shasum -a 256 /usr/local/libexec/stafeto-xtask

Keep `XTASK_SHA256` empty for now. Run the signer once for real, with the user switch, to see
that it starts as `_stafetosign`, reads the settings of root and passes the ownership checks:

    sudo -u _stafetosign /usr/local/libexec/stafeto-sign resign

The expected answer is `no xtask is pinned: XTASK_SHA256 is empty ...`, after every other check
(the settings file, the host names, `/usr/local/etc/stafeto-sign.d` and the AWS CLI are owned by
root, with no directory above them writable by others). Any other message is a fault to cure
first: a path that is not owned by root, a missing setting, or a user switch that does not work.
Only then set the pin:

    sudoedit /usr/local/etc/stafeto-sign.conf     # XTASK_SHA256=<the hash>

A release of a new series needs a new pin first, because the series is part of the binary
(the signer stops with a message when the index it made names another series). The weekly job
runs with the pin of the newest release.

**Do not install the plist (step 6) before this step is done, trial run included.** The signer
refuses to run while `XTASK_SHA256` is empty, and the plist does nothing before the pin.

## 4. The key, in one session without a network

Plug in ROOT-A and ROOT-B, then turn the network off. The name of the key carries the year of use;
the plan names it `stafeto-release-2027`. The signer user needs no tree for this: the pinned
`xtask` makes the key.

1. Make the key as the signer user. The private file never leaves `/var/stafeto-sign/keys`:

        sudo -u _stafetosign -H sh -c 'mkdir -p /var/stafeto-sign/work/keys-session && cd /var/stafeto-sign/work/keys-session && mkdir -p xtask tools && touch Cargo.toml xtask/Cargo.toml tools/build-relibc.py && /usr/local/libexec/stafeto-xtask keys release stafeto-release-2027 --dir /var/stafeto-sign/keys'

   It prints the public line only (the three empty files are the markers that `xtask` looks for
   to find a workspace).
2. Hand the public file to the owner's account (it is public) and certify it with the root from the
   disk. Run this in a checkout of `main`, as the owner:

        sudo cp /var/stafeto-sign/keys/stafeto-release-2027.pub /tmp/stafeto-release-2027.pub
        sudo chmod 644 /tmp/stafeto-release-2027.pub
        cargo --offline xtask keys certify --root /Volumes/ROOT-A/stafeto-root-1.key \
            --key /tmp/stafeto-release-2027.pub --purpose packages --out keys/stafeto-release-2027.cert
        cargo --offline xtask keys show keys/stafeto-release-2027.cert
        rm /tmp/stafeto-release-2027.pub

   `show` prints the key, the issuer, the purpose and the term (396 days from today unless `--days`
   says otherwise). The certificate is a public file. Install it for the signer, as root:

        sudo install -o root -g wheel -m 0644 keys/stafeto-release-2027.cert /usr/local/etc/stafeto-sign.d/
3. Back up the private key on both disks and compare the copies:

        sudo install -m 0600 /var/stafeto-sign/keys/stafeto-release-2027.key /Volumes/ROOT-A/
        sudo install -m 0600 /var/stafeto-sign/keys/stafeto-release-2027.key /Volumes/ROOT-B/
        sudo cmp /var/stafeto-sign/keys/stafeto-release-2027.key /Volumes/ROOT-A/stafeto-release-2027.key
        sudo cmp /var/stafeto-sign/keys/stafeto-release-2027.key /Volumes/ROOT-B/stafeto-release-2027.key

   Eject both disks and put them away. Turn the network on.
4. Optional, same session: a spare root `stafeto-root-2` on the disks
   (`cargo --offline xtask keys root stafeto-root-2 --dir /Volumes/ROOT-A`, copy to ROOT-B, `cmp`).
   Adding it to `OFFICIAL_ROOTS` is a change of the tree that goes through review, and only images
   built after it carry it.
5. Commit `keys/stafeto-release-2027.cert` in a branch and merge it into `main`, then update the
   mirror. The signer reads the name of the key from the newest certificate in
   `/usr/local/etc/stafeto-sign.d`, so a new year needs a new file there and no change of the
   script. The signer stops with a message when the file `<name>.key` is missing, when its mode is
   not 600, or when the certificate would end within 35 days.

## 5. The package host (Cloudflare R2)

The host is a bucket of Cloudflare R2 served at `https://pkg.stafeto.org`. The owner does these
steps in the Cloudflare dashboard, in a browser:

1. The account and the domain `stafeto.org`: turn on two-factor authentication for the account,
   lock the domain at the registrar (registrar lock), and turn on DNSSEC for the zone (the DS record
   goes to the registrar).
2. Activate R2 for the account (it asks for a payment method; the use here is far under the free
   quota).
3. Create the bucket `stafeto-packages` with the location hint EEUR (Eastern Europe). Leave the public
   `r2.dev` address off.
4. On the bucket, Settings, Custom Domains: add `pkg.stafeto.org`. Cloudflare makes the DNS record
   itself, and the bucket is served only through that name.
5. R2, Manage API Tokens: create a token with the permission Object Read & Write, limited to the one
   bucket `stafeto-packages`. Note the account id (the host part of the S3 address
   `https://<account id>.r2.cloudflarestorage.com` that the page shows), the Access Key ID and the
   Secret Access Key (shown once).

Copy the key into the one file that the signer reads (step 2 puts the directory there). Type it
yourself, so that no agent and no file of any other user ever holds it:

    sudo install -d -o root -g wheel -m 0755 /usr/local/etc/stafeto
    sudoedit /usr/local/etc/stafeto/r2-key        # AWS_ACCESS_KEY_ID=... and AWS_SECRET_ACCESS_KEY=...
    sudo chown root:_stafetosign /usr/local/etc/stafeto/r2-key
    sudo chmod 0640 /usr/local/etc/stafeto/r2-key

One key serves both buckets (`stafeto-packages` and `stafeto-releases`): make the token with the
permission Object Read & Write on both. Never log in with `wrangler` or `flarectl` as the owner's own
user: their login is kept in that user's home directory, which agents can read. The token above is all
the tooling needs, and this file is the only place it lives.

Put the account id into `/usr/local/etc/stafeto-sign.conf`:

    PKG_BUCKET=stafeto-packages
    PKG_S3_ENDPOINT=https://<account id>.r2.cloudflarestorage.com

(`PKG_HOST=pkg.stafeto.org`; the region is `auto` whenever the endpoint is set, and `R2_KEY_FILE`
names the key file, `/usr/local/etc/stafeto/r2-key` by default.) The signer sends every call of the aws CLI to that endpoint. It clears no cache:
the index, its signature and `revoked` are uploaded with `Cache-Control: max-age=300`, which is how
long a client or the edge may hold an old one, and the package files are uploaded as immutable.

The signer tests the file and an upload itself. `check` runs no xtask, so it goes on while the pin of step 3 is empty and prints `the xtask pin is not set`; `resign` and `release` refuse until it is set:

    sudo -n -u _stafetosign /usr/local/libexec/stafeto-sign check

It checks the settings and the key file (root owns it and the directories above it, group
`_stafetosign`, mode 0640), uploads a small object to `check/` in the bucket, reads it back from
`https://pkg.stafeto.org` and removes it. The CLI is told to compute checksums only when an operation
requires them, which R2 needs. The signer passes the key to `aws` through its environment, with
`AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` set to `/dev/null`, so no profile is read.

(The token cannot delete if it was made without that permission: Object Read & Write includes it. A
narrower token can leave the test object; it is a few bytes.) Change the token every year with the
certificate: make a new one, put it into the key file, run `check`, delete the old one in the dashboard.

The CloudFormation templates `tools/aws/package-host-cert.yaml` and `tools/aws/package-host.yaml`
describe the same host on S3 behind CloudFront, with an IAM publisher. They are an unused
alternative; nothing above deploys them, and `PKG_S3_ENDPOINT` left empty makes the signer use the
S3 of AWS with the bucket they make.

## 6. The weekly signature

Only after step 3 (the pin) and step 4 (the key and its certificate):

    sudo install -o root -g wheel -m 0644 tools/sign/org.stafeto.resign.plist /Library/LaunchDaemons/
    sudo -u _stafetosign -H touch /var/stafeto-sign/log/resign.log
    sudo launchctl bootstrap system /Library/LaunchDaemons/org.stafeto.resign.plist

The job runs on Mondays at 05:17 local time; launchd runs a start missed during sleep after the
Mac wakes. It signs again every series for which a release left an anchor. To run it now:

    sudo launchctl kickstart -k system/org.stafeto.resign
    sudo -u _stafetosign tail -n 20 /var/stafeto-sign/log/resign.log

A good week writes one line per series: `resign <series> serial <N> expires <date>`. A refused
series writes `resign <series> refused: <reason>` and the job exits with 1. The coordinator reads
the log once a week and checks the date of `expires` (the index lives 30 days, three weeks of
margin remain).

A series published before the local chain (0.7 on the GitHub pages) has no anchor in the signer's
state. Seed it once from the signed copy of its release: put `INDEX` and `INDEX.sig` of that copy
into `/var/stafeto-sign/state/anchors/<series>/` (as `_stafetosign`) and make the host serve the
series; until then the job says `no series holds an anchor`.

## 7. A release

1. Update the mirror (step 2) with the tag, and pin an `xtask` built from it if the series is new
   (step 3).
2. Build the release files as the build user. It clones the tag from the mirror and builds in its
   own home:

        sudo -n -u _stafetobuild /usr/local/libexec/stafeto-build release v0.8.0

   The files are left in `/var/stafeto-build/out/v0.8.0/input`. For a later release of a published
   series the builder carries the packages of the anchor copy in `/Users/Shared/stafeto-release/anchors/<series>`.
3. Sign and upload:

        sudo -n -u _stafetosign /usr/local/libexec/stafeto-sign release v0.8.0

   The signer checks that the tag names the version of `Cargo.toml`, takes the files only from the
   directory of the build user (it refuses a file that another user owns or can write, and any
   link), and runs `release-check`, `pkg-sign`, `image-repack` (both images), `repo --from --official
   --relative --serial-after`, and `repo --check --official`. It keeps the signed copy of the index
   as the anchor, uploads the package files first and then `revoked`, `INDEX.sig` and `INDEX` (the index files with
   `Cache-Control: max-age=300`). The signed files stay in
   `/Users/Shared/stafeto-release/v0.8.0/signed`.
4. Make the archives from the signed files, as the build user:

        sudo -n -u _stafetobuild /usr/local/libexec/stafeto-build pack v0.8.0

   They are in `/var/stafeto-build/out/v0.8.0/dist` for the owner to publish.
5. When the index cache has run out (five minutes) check what clients will see:

        /usr/local/libexec/stafeto-xtask repo --check --official --remote https://<PKG_HOST>/<series>/aarch64

The index names every file by a relative path, so the files can move to another host with the DNS
record alone; no signed record changes.

## Open points

- A client that fetches `INDEX` and `INDEX.sig` in the seconds between the two uploads can see a
  mismatch; it retries, and the cache hides most of it.
- The index of series before 0.8 names its files by full addresses in GitHub releases. `pkg` reads
  both forms, and `xtask repo --check` accepts both.
- Source archives of a package that is carried from an older index keep the address they had when
  the archive is not among the files of the build.
- The build runs the whole of `release-build` as `_stafetobuild`, so a change of a build script in
  a merged commit runs there. The user holds no key and writes nothing the signer reads except
  `out/`, and the owner reads the diff of the tag before the build; the signed result is checked by
  `release-check` and `repo --check`, but the content of an image or a package is the build's.
- The git of `/usr/bin` refuses a repository that another user owns unless `safe.directory` names it;
  the scripts name the mirror (root-owned, which no agent can write) and nothing else. The two users
  run it as themselves, which is untested here (the dry run reads the checkout as its own user).
