# Signing and publishing a release on the owner's Mac

From series 0.8 the release key lives on the owner's Mac, and the packages are served from an S3
bucket behind CloudFront. This page lists what the owner installs and runs, in order. The design
and the reasons are in the plan `tasks/2026-12-12-local-release-plan.md` of the design notes.
`<PKG_HOST>` is the host name the images carry (`pkg.<domain>`), `<ZONE_ID>` the Route 53 zone of
the domain when the DNS is kept there.

What is in the tree:

| File | Purpose |
|---|---|
| `tools/sign/make-signer.sh` | makes the hidden user `_stafetosign` and its directories |
| `tools/sign/stafeto-sign` | the script that signs: `resign` and `release <tag>` |
| `tools/sign/stafeto-sign.conf.example` | the settings (host, bucket, distribution) |
| `tools/sign/org.stafeto.resign.plist` | the weekly job of launchd |
| `tools/aws/package-host-cert.yaml` | the certificate of the host (CloudFormation, us-east-1) |
| `tools/aws/package-host.yaml` | the bucket, the distribution, the DNS records, the publisher (eu-central-1) |

Nothing here makes a key or an AWS resource by itself. Every command below is run by the owner.

## What the model protects

The release key is a file owned by the user `_stafetosign` (mode 0600, in a home of mode 0700).
Processes of the owner's own user and the agents that run under it cannot open it, and they have
no sudo. The signer runs only as that user, either started by launchd (`resign`) or by the owner
through `sudo -u _stafetosign` (`release`). `xtask` takes the key as a path (`--key`) and prints no
key material; the script prints names of files and numbers.

`resign` signs the index the host serves again, with a new serial and a new term. It passes the
anchor of the series (the signed copy that the last release left in the signer's state) to
`cargo xtask repo resign`, which refuses an index whose records differ from the anchor's, whose
signature the official roots do not accept, or whose serial would go back. The key therefore signs
no record that a release did not put there, and the action is safe without a person.

The tree the signer builds is the tree of `main` (`resign`) or of the tag (`release`). The signer
refuses a commit that does not descend from the one it built last, so a rewritten history does not
reach the key. The code of `main` still runs as the signing user: review of what lands in `xtask` and
in `tools/sign/` is the protection, as it was for the workflow files.

## 1. Before anything: the disks and a dry run

1. Plug in ROOT-A and ROOT-B and open both. Check that `stafeto-root-1.key` is on each. If the
   disks are gone, a new key cannot be certified by `stafeto-root-1`; stop and ask for a decision on
   a new root (only images of 0.8.0 and later would accept it).
2. Run the dry run from a checkout of this tree. It makes a throwaway root and release key in a
   temporary directory, signs a demonstration repository, signs it again, shows that a changed
   index is refused, and deletes the directory:

        tools/sign/stafeto-sign --dry-run resign
        tools/sign/stafeto-sign --dry-run release v0.8.0

   The first prints `resign <series> serial 2 ...` and ends with "refused a changed copy of it".
   The second prints the commands a release would run and runs none of them.

## 2. The signer user

    tools/sign/make-signer.sh --print          # read the commands
    sudo tools/sign/make-signer.sh

The user has no password and no shell, is hidden, and has the home `/var/stafeto-sign`
(subdirectories `keys`, `state`, `work`, `log`, `.aws`, all mode 0700). The directory
`/Users/Shared/stafeto-release` holds the files of a signed release for the owner to publish.

Install the script and the settings (root owns both, nobody else may write them):

    sudo install -o root -g wheel -m 0755 tools/sign/stafeto-sign /usr/local/libexec/stafeto-sign
    sudo install -o root -g wheel -m 0644 tools/sign/stafeto-sign.conf.example /usr/local/etc/stafeto-sign.conf
    sudoedit /usr/local/etc/stafeto-sign.conf     # PKG_HOST now, PKG_BUCKET and PKG_DISTRIBUTION after step 5

The toolchain of the user (once, with the network on; `git` and `aws` are on the Mac already, the
script finds `aws` in `/opt/homebrew/bin`):

    sudo -u _stafetosign -H sh -c 'curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none'
    sudo -u _stafetosign -H git clone https://github.com/stafeto/stafeto.git /var/stafeto-sign/work/stafeto
    sudo -u _stafetosign -H sh -c 'cd /var/stafeto-sign/work/stafeto && PATH=$HOME/.cargo/bin:$PATH && rustup toolchain install && cargo build --locked -p xtask'

## 3. The key, in one session without a network

Plug in ROOT-A and ROOT-B, then turn the network off. The name of the key carries the year of use;
the plan names it `stafeto-release-2027`.

1. Make the key as the signer user. The private file never leaves `/var/stafeto-sign/keys`:

        sudo -u _stafetosign -H sh -c 'cd /var/stafeto-sign/work/stafeto && PATH=$HOME/.cargo/bin:$PATH && cargo --offline xtask keys release stafeto-release-2027 --dir /var/stafeto-sign/keys'

   It prints the public line only.
2. Hand the public file to the owner's account (it is public) and certify it with the root from the
   disk. Run this in a checkout of `main`, as the owner:

        sudo cp /var/stafeto-sign/keys/stafeto-release-2027.pub /tmp/stafeto-release-2027.pub
        sudo chmod 644 /tmp/stafeto-release-2027.pub
        cargo --offline xtask keys certify --root /Volumes/ROOT-A/stafeto-root-1.key \
            --key /tmp/stafeto-release-2027.pub --purpose packages --out keys/stafeto-release-2027.cert
        cargo --offline xtask keys show keys/stafeto-release-2027.cert
        rm /tmp/stafeto-release-2027.pub

   `show` prints the key, the issuer, the purpose and the term (396 days from today unless `--days`
   says otherwise). The certificate is a public file.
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
5. Commit `keys/stafeto-release-2027.cert` in a branch and merge it into `main`. The signer reads the
   name of the key from the newest certificate of `keys/`, so a new year needs no change of the
   script. The signer stops with a message when the file `<name>.key` is missing, when its mode is
   not 600, or when the certificate would end within 35 days.

## 4. The package host (CloudFormation)

The certificate must live in us-east-1 (CloudFront reads it there), the bucket in eu-central-1, so
there are two stacks. With the domain in Route 53 the validation records and the host records are
made by the stacks:

    aws cloudformation deploy --region us-east-1 --stack-name stafeto-package-host-cert \
        --template-file tools/aws/package-host-cert.yaml \
        --parameter-overrides DomainName=<PKG_HOST> HostedZoneId=<ZONE_ID>
    aws cloudformation describe-stacks --region us-east-1 --stack-name stafeto-package-host-cert \
        --query 'Stacks[0].Outputs'

    aws cloudformation deploy --region eu-central-1 --stack-name stafeto-package-host \
        --template-file tools/aws/package-host.yaml --capabilities CAPABILITY_NAMED_IAM \
        --parameter-overrides DomainName=<PKG_HOST> HostedZoneId=<ZONE_ID> CertificateArn=<CertificateArn>
    aws cloudformation describe-stacks --region eu-central-1 --stack-name stafeto-package-host \
        --query 'Stacks[0].Outputs'

With the DNS kept outside Route 53, leave `HostedZoneId` empty: the first stack waits until the
CNAME that ACM shows for the certificate is added at the DNS host, and after the second stack the
owner points `<PKG_HOST>` (CNAME) at the output `DistributionDomainName`. Add the CAA records that
allow `amazon.com`, `amazontrust.com`, `awstrust.com` and `amazonaws.com` there too.

Put the outputs `BucketName` and `DistributionId` into `/usr/local/etc/stafeto-sign.conf`
(`PKG_BUCKET`, `PKG_DISTRIBUTION`).

The publisher is an IAM user that can write to the bucket (put, read, list, no delete) and create
invalidations of this distribution, and nothing else. Make its access key once, straight into the
file of the signer user, so that the secret is never shown:

    aws iam create-access-key --user-name stafeto-package-publisher --output json \
      | python3 -c 'import json,sys; k=json.load(sys.stdin)["AccessKey"]; print("[stafeto-publish]\naws_access_key_id = %s\naws_secret_access_key = %s" % (k["AccessKeyId"], k["SecretAccessKey"]))' \
      | sudo -u _stafetosign -H tee /var/stafeto-sign/.aws/credentials >/dev/null
    sudo -u _stafetosign -H sh -c 'chmod 600 /var/stafeto-sign/.aws/credentials; printf "[profile stafeto-publish]\nregion = eu-central-1\n" > /var/stafeto-sign/.aws/config'

Change the key every year with the certificate (`aws iam create-access-key`, then
`aws iam delete-access-key` for the old one).

## 5. The weekly signature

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
series; until then the job says `no series holds an anchor` or skips it.

## 6. A release

As the owner, in a checkout of the tag, build the release files (this is the build job of the old
workflow; it holds no key):

    cargo xtask release-build --previous /Users/Shared/stafeto-release/anchors/<series>   # a later release of a published series
    cargo xtask release-build                                                             # the first release of a series
    sudo mkdir -p /Users/Shared/stafeto-release/input && sudo rm -rf /Users/Shared/stafeto-release/input/v0.8.0
    sudo cp -R target/stafeto-release /Users/Shared/stafeto-release/input/v0.8.0
    sudo chmod -R a+rX /Users/Shared/stafeto-release/input

Sign and upload (Touch ID for sudo):

    sudo -u _stafetosign /usr/local/libexec/stafeto-sign release v0.8.0 --input /Users/Shared/stafeto-release/input/v0.8.0

The script checks that the tag names the version of `Cargo.toml`, copies the input into its own
tree and runs `release-check`, `pkg-sign`, `image-repack` (both images), `repo --from --official
--relative --serial-after`, `repo --check --official`, and `release-pack`. It keeps the signed copy
of the index as the anchor, uploads the package files first and then `revoked`, `INDEX.sig` and
`INDEX`, and clears the cache for the index paths. The release archives wait in
`/Users/Shared/stafeto-release/<tag>/dist` for the owner to publish.

When the cache is clear (a few minutes) check what clients will see:

    cargo xtask repo --check --official --remote https://<PKG_HOST>/<series>/aarch64

The index names every file by a relative path, so the files can move to another host with the DNS
record alone; no signed record changes.

## Open points

- A client that fetches `INDEX` and `INDEX.sig` in the seconds between the two uploads can see a
  mismatch; it retries, and the cache hides most of it.
- The index of series before 0.8 names its files by full addresses in GitHub releases. `pkg` reads
  both forms, and `xtask repo --check` accepts both.
- Source archives of a package that is carried from an older index keep the address they had when
  the archive is not among the files of the build.
