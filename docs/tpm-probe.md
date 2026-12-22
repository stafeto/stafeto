# The TPM probe of the EFI loader

The VPN image derives its server identity from the TPM of the instance (stafeto-design `tasks/2026-12-22-vpn-keys-decision.md`, section 1, task 2). Before any product code relies on it, the probe build of the loader answers one question: does the loader find `EFI_TCG2_PROTOCOL` on a Graviton instance with NitroTPM, and does a value derived from the TPM stay the same after a reboot and after a stop and start, differ on another instance, and can the loader fetch random bytes from it.

## What the probe build is

`boot/efi-loader` with the cargo feature `tpm-probe` (never in a product image, off by default; the loader without the feature is byte for byte the code it was). Early in `main`, before any file is read, it calls `tpm::probe` (`boot/efi-loader/src/tpm.rs`). The commands and the bounded parsing of every answer live in the host-tested crate `boot/tpm-wire`.

The probe prints, on the console, lines that start with `efi-loader: tpm:`:

* whether `EFI_TCG2_PROTOCOL` was found, the protocol version, whether the protocol reports a TPM present, the manufacturer id, the maximum command and response sizes, the hash algorithms and the active banks;
* `TPM2_GetCapability` for the properties (family, level, revision, manufacturer) and for the commands, and a line `the TPM lacks X` for each command the probe needs and the TPM does not list (GetCapability, GetRandom, CreatePrimary, HMAC, FlushContext);
* `TPM2_ReadClock`: the reset count and the restart count of the TPM, which show how many starts this TPM state has seen;
* `TPM2_GetRandom`: 2 x 32 bytes; the line says whether they worked, differ and are not constant, and shows no byte;
* the derivation: `TPM2_CreatePrimary` in the owner hierarchy with a fixed keyed-hash template, `TPM2_HMAC` of the constant string `stafeto vpn identity 1`, HKDF-SHA-256 to an X25519 private key, and the line `identity fingerprint <64 hex digits>`: SHA-256 of a label and the X25519 public key. The HMAC output and the private key are erased after use and never printed. The derivation runs twice in one boot, and a line says whether both fingerprints agree;
* a summary line `tpm: summary: ...`, which is the end marker for `cargo xtask aws boot --end`.

Every failure (no protocol, no TPM present, a transport error, a response code, a malformed answer) ends its step with a line that names it, and the boot goes on.

## Proof without AWS: `cargo xtask efi-tpm`

QEMU 11.1.2 with its edk2 firmware (`edk2-aarch64-code.fd`) has TCG2 support: with `-device tpm-tis-device` over swtpm (`brew install swtpm`) the loader finds the protocol. The command boots the real kernel to the shell six times under `guest-slot`:

* one swtpm state, boot 1 and boot 2: the same fingerprint;
* a fresh state: another fingerprint;
* no TPM device: `no EFI_TCG2_PROTOCOL (NOT_FOUND)`, no fingerprint;
* a TPM profile without `TPM2_HMAC`: the missing command is named, `HMAC: failed: response code 0x143`, no fingerprint;
* a TPM profile without `TPM2_GetRandom` and `TPM2_HMAC`: `GetRandom: failed`, `HMAC: failed`, no fingerprint.

All six boots reach the shell, and no probe line outside the fingerprint line holds a hexadecimal run of 64 digits or more.

## The AWS half

Nothing below has been run. It starts only on the coordinator's word.

Facts from the AWS documentation, read on 22 December 2026:

* NitroTPM is enabled by registering the image with `--tpm-support v2.0` and `--boot-mode uefi`; it cannot be enabled later. The instance gets it at launch; it cannot be turned off. The image also takes `--imds-support v2.0`, which `cargo xtask aws image` already passes.
* T4g and C6g are in the list of supported types. There is no extra charge for NitroTPM.
* The NitroTPM state is not in EBS snapshots. BitLocker volumes sealed to it work on the original instance only. The documentation says nothing direct about the state across a stop and start; that is what this run measures.
* `get-console-output --latest` returns serial console output with a `Timestamp`, on Nitro instances. The buffer holds the most recent 64 KB. No output is recorded while an EC2 Serial Console session is connected, so the run does not use `--serial`. Screenshots do not work on Graviton.
* `aws ec2 get-instance-tpm-ek-pub --instance-id I --key-type rsa-2048 --key-format der` returns the public endorsement key of the instance's NitroTPM: an independent witness of which TPM an instance has.
* Whether the AWS UEFI firmware of Graviton offers `EFI_TCG2_PROTOCOL` to the loader is not documented. It is the first question the probe answers.

`cargo xtask aws image --tpm-probe` builds the disk with the `tpm-probe` loader, registers the image with `--tpm-support v2.0` (and `--boot-mode uefi`, `--imds-support v2.0` as always), and refuses `--public`, `--publish`, `--disk`, `--layered`, `--marks` and `--dump`. Every other guard of `xtask aws` holds: the tags `project=stafeto` and `session=<id>`, the journal, a closed security group with no rule in and none out, `t4g.small` with standard credits, `HttpTokens=required`, the `expires` tag and the timer of EventBridge Scheduler (two hours by default). The repo's one CloudFormation file for the account is `docs/aws-expiry-role.yaml` (the role of that timer); the probe adds no stack and no role, so nothing is created by CloudFormation.

### Steps

Region `eu-central-1`, profile `stafeto`. The session id `S` (digits and dashes) is chosen first and passed to every command; the session directory is `target/aws/$S` of the checkout that runs the commands, with the journal `ledger.tsv`.

```
export AWS_PROFILE=stafeto AWS_REGION=eu-central-1 AWS_DEFAULT_REGION=eu-central-1

# 0. Preflight, no cost. Credentials, the direct EBS path, the guards.
cargo xtask aws check
aws ec2 describe-instance-types --instance-types t4g.small --query 'InstanceTypes[0].[Hypervisor,SupportedBootModes]'    # nitro, uefi
cargo xtask aws sweep                                                    # nothing of the project is left over

# 1. The image: the disk, two snapshots through the EBS direct API, register-image with --tpm-support v2.0.
S=$(date +%Y%m%d-%H%M%S)
cargo xtask aws image --tpm-probe --session $S
AMI=$(cat target/aws/$S/ami-tpm-probe.txt)
aws ec2 describe-images --image-ids $AMI --query 'Images[0].[TpmSupport,BootMode,ImdsSupport]'    # v2.0 uefi v2.0

# 2. Instance A, boot 1. Launches, waits for "tpm: summary", prints the console, stops the instance and keeps it.
cargo xtask aws boot --ami $AMI --session $S --end "tpm: summary" --timeout 900 --stop
cp target/aws/$S/console.log console-A1.txt
A=$(awk -F'\t' '$1=="created" && $2=="instance" {print $3}' target/aws/$S/ledger.tsv | head -1)
aws ec2 get-instance-tpm-ek-pub --instance-id $A --key-type rsa-2048 --key-format der --query KeyValue --output text | shasum -a 256 > ek-A-1

# 3. Instance A, boot 2: leave A stopped for at least two minutes (step 2 stopped it), then start it.
sleep 150
N=$(aws ec2 get-console-output --instance-id $A --latest --output json | jq -r .Output | grep -ac 'efi-loader: stafeto EFI loader')
T=$(date -u +%s); aws ec2 start-instances --instance-ids $A; aws ec2 wait instance-running --instance-ids $A
console_after $A $T boot2 $N                                              # paste the function below into the shell first

# 4. Instance A, boot 3: a reboot.
N=$(aws ec2 get-console-output --instance-id $A --latest --output json | jq -r .Output | grep -ac 'efi-loader: stafeto EFI loader')
T=$(date -u +%s); aws ec2 reboot-instances --instance-ids $A
console_after $A $T boot3 $N

# 4b. Instance A, boot 4: a second stop of at least two minutes, then a start.
aws ec2 stop-instances --instance-ids $A; aws ec2 wait instance-stopped --instance-ids $A; sleep 150
N=$(aws ec2 get-console-output --instance-id $A --latest --output json | jq -r .Output | grep -ac 'efi-loader: stafeto EFI loader')
T=$(date -u +%s); aws ec2 start-instances --instance-ids $A; aws ec2 wait instance-running --instance-ids $A
console_after $A $T boot4 $N
aws ec2 get-instance-tpm-ek-pub --instance-id $A --key-type rsa-2048 --key-format der --query KeyValue --output text | shasum -a 256 > ek-A-2

# 5. Instance B from the same image, one boot. --stop keeps B so that its endorsement key can be read before the removal.
cargo xtask aws boot --ami $AMI --session $S --end "tpm: summary" --timeout 900 --stop
cp target/aws/$S/console.log console-B.txt
B=$(awk -F'\t' '$1=="created" && $2=="instance" {print $3}' target/aws/$S/ledger.tsv | sed -n 2p)
aws ec2 get-instance-tpm-ek-pub --instance-id $B --key-type rsa-2048 --key-format der --query KeyValue --output text | shasum -a 256 > ek-B

# 6. Compare (the commands below the function).
```

`console_after INSTANCE EPOCH NAME STARTS` waits for output that holds more boots than before the action. A newer `Timestamp` alone is not enough: after the reboot of the run on 22 December 2026 the timestamp moved while the text still held the old boot, and the new boot was posted about two minutes later, appended to the old one (after a stop and start the buffer was empty at the start and held the one new boot). `STARTS` is the number of lines `efi-loader: stafeto EFI loader` in the buffer before the action. The function is to paste into the shell:

```
console_after() {
  for i in $(seq 1 80); do
    aws ec2 get-console-output --instance-id "$1" --latest --output json > "$3.json"
    ts=$(jq -r '.Timestamp | sub("\\.[0-9]+";"") | sub("\\+00:00$";"Z") | fromdateiso8601' "$3.json" 2>/dev/null)
    if [ -n "$ts" ] && [ "$ts" -gt "$2" ] && jq -r .Output "$3.json" | grep -q 'tpm: summary' \
       && [ "$(jq -r .Output "$3.json" | grep -c 'efi-loader: stafeto EFI loader')" -gt "$4" ]; then
      jq -r .Output "$3.json" | tr -d '\r' > "$3.txt"; return 0
    fi
    sleep 15
  done
  echo "no new console output for $1"; return 1
}
```

`Timestamp` looks like `2026-12-22T09:31:14+00:00`; the `sub` calls above fit it. When the buffer holds two boots, `boot3.txt` holds both: the new one is the last. Each `boot` command writes the console to `target/aws/$S/console.log` and overwrites it, so the steps copy it after step 2 and after step 5.

For each boot, the evidence is the three lines `tpm: ReadClock: ok, reset count R, restart count N`, `tpm: identity fingerprint F` and `tpm: second derivation in this boot: same fingerprint`, and the lines `EFI_TCG2_PROTOCOL found` and `GetRandom: ok`:

```
for f in console-A1.txt boot2.txt boot3.txt console-B.txt; do grep -h 'efi-loader: tpm:' $f; done
```

### Reading the result

| Observation | Meaning |
|---|---|
| `no EFI_TCG2_PROTOCOL` on A | The firmware of Graviton does not offer the protocol to the loader. Derivation in the loader is out; the decision falls to its fallback (Parameter Store through a role). Stop here and clean. |
| Protocol found, `the TPM lacks HMAC` or `CreatePrimary` | The derivation of the decision does not work as written. The lines say which command; the next candidate is a sealed object (`CreatePrimary` plus `Create`, `Load`, `Unseal`) or `TPM2_NV` with a random value written once. |
| Fingerprints of boots 1, 2 and 3 equal, boot of B different, the EK hashes of A equal in `ek-A-1` and `ek-A-2` | The goal is met: the identity survives a reboot and a stop and start, and differs per instance. |
| Boot 1 equals boot 3 (reboot) and boot 2 (start) differs, `reset count` of boot 2 is 1 or the EK hash changed | A stop and start gives the instance a new TPM state: the identity lives as long as one running period only. The decision text on "the same after stop and start" is wrong and the guide must say a stop replaces the key. |
| Fingerprints differ but `reset count` grows | The derivation is not deterministic on this TPM (for example a template field the TPM fills in). Compare the two derivations of one boot first: `DIFFERENT fingerprint` there points at the template. |
| `GetRandom: failed` or constant | The second entropy input of the decision does not exist on this TPM. |

### Removal and price

```
cargo xtask aws clean --session $S      # terminates the instances, deregisters the image, deletes the snapshots, the volumes, the group and the timer
cargo xtask aws sweep                   # lists anything tagged project=stafeto, other sessions' resources included
aws ec2 describe-instances --filters Name=tag:session,Values=$S Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId'
aws ec2 describe-images --owners self --filters Name=tag:session,Values=$S --query 'Images[].ImageId'
aws ec2 describe-snapshots --owner-ids self --filters Name=tag:session,Values=$S --query 'Snapshots[].SnapshotId'
aws ec2 describe-volumes --filters Name=tag:session,Values=$S --query 'Volumes[].VolumeId'
```

The profile of the repo's AWS commands has no right for the tagging API (`tag:GetResources` is denied), so a listing over all kinds goes through the per-kind calls above, plus `describe-security-groups`, `describe-key-pairs`, `describe-network-interfaces` and `aws scheduler list-schedule-groups --name-prefix stafeto-$S` with the same session tag or name. A schedule group stays visible for about a minute after its deletion. The run creates no bucket, stack or role. Terminated instances show for about an hour with the state `terminated`.

The timer terminates any instance two hours after its launch even if nobody runs `clean`; a stopped instance A must be started and read inside that time (steps 2 to 5 took about 35 minutes of the run on 22 December 2026, apart from the build of the image, which took about 10 minutes).

Price, with the figures of the repo (t4g.small 0.0184 USD per hour in eu-central-1, `PRICE_SMALL` in `xtask/src/aws.rs`, itself marked unverified): instance A ran about 30 minutes in all and B about 2 minutes, so the instances cost under 0.02 USD. Two gp3 volumes per instance (1 GiB root, 2 GiB data from the image) for an hour are under 0.001 USD, the two snapshots (3 GiB, mostly zero blocks, direct API) about 0.01 USD for a day, the `PutSnapshotBlock` calls (a few hundred) under 0.01 USD. NitroTPM is free. The whole run is under 0.05 USD.

### Open points of the run

* The probe uses the owner hierarchy with an empty authorization. NitroTPM accepted it. If a TPM sets an owner password, `CreatePrimary` answers `TPM_RC_BAD_AUTH` (0x98E) and the line shows the code.
* swtpm proves the encodings and the logic. NitroTPM may answer `GetCapability(commands)` or the `TPM2_HMAC` of a keyed-hash primary in another way, and only the AWS run shows that.
* The probe does not time the commands: the console lines carry no time stamps.

## Result of the run on AWS (22 December 2026)

One private image (`--tpm-support v2.0`, `--boot-mode uefi`, `--imds-support v2.0`, arm64), two `t4g.small` instances of it in `eu-central-1`, `HttpTokens=required`, no key pair, a security group with no rule. `describe-instances` shows `TpmSupport v2.0` on the instances. The console lines are in stafeto-design `reports/2026-12-22-nitrotpm-probe-console.txt`.

* The firmware of Graviton offers `EFI_TCG2_PROTOCOL` to the loader: protocol 1.1, TPM present, manufacturer id `0x4e5a4d41` ("AMZN"), TPM family 2.0, revision 1.62, SHA-1 excluded (hash algorithms `0xe`: SHA-256, SHA-384, SHA-512), maximum command and response 4096 bytes.
* Every command the probe uses is listed by the TPM and answered with response code 0: GetCapability (properties and commands), ReadClock, GetRandom, CreatePrimary in the owner hierarchy with empty authorization, HMAC, FlushContext. `GetRandom` gave 2 x 32 bytes that differ and are not constant.
* The fingerprint of instance A was the same in all four boots: the first boot, a start after a stop of over two minutes, a reboot and a start after a second stop of over two minutes. Each boot also derived it twice with the same result. Instance B, from the same image, gave another fingerprint. The endorsement key (`get-instance-tpm-ek-pub`) of A was the same before and after the stops and starts, and B's differed.
* The reset count of A grew by one per boot (2, 3, 4, 5): the TPM state of an instance lives through reboots and through stop and start. B started at 2.
* The commands are not timed by the probe.

## The identity of the VPN image (feature `vpn-identity`)

The cargo feature `vpn-identity` of `boot/efi-loader` is the product use of what the probe proved (stafeto-design `tasks/2026-12-22-vpn-keys-decision.md`, sections 1 and 4, row 6 of section 6). It is for the VPN image only. A loader built without it has the code it had before this feature, with one deliberate change: the boot seed is erased where it lies in `main` and no longer copied out of its holder with `take` (the disassembly before the feature matched instruction for instruction, and the release build has the same size, 82,432 bytes), and `kboot` and `firmware-tree` keep their parsing and tree building as they were unless the feature `identity` is on, which the kernel and this loader turn on.

What the loader does, before `ExitBootServices`:

* It looks for `EFI_TCG2_PROTOCOL`. Only "no handle has the protocol" (`NOT_FOUND`) means "no TPM on this machine": it gives the kernel nothing, the state of the page for init is NONE, and the VPN service keeps a key for one boot and says so. Every other outcome is a failure with a code of its own and no seed: any other error of the lookup, a protocol that cannot be opened or asked (code 4), and a protocol that says no TPM is present (code 5). A key never changes without the owner asking; the line on the console names the way out, `identity boot` in the user data, which gives a key for one boot.
* It asks the TPM for 32 bytes of `TPM2_GetRandom` and mixes them as a fourth source into the boot seed of `/chosen/rng-seed`, beside `EFI_RNG_PROTOCOL` (`rng::collect` of the VPN image; the line `boot seed 64 bytes (efi-rng, tpm-random)` names the sources and no byte).
* It derives the identity seed: `TPM2_CreatePrimary` in the owner hierarchy with the fixed keyed-hash template, `TPM2_HMAC` of the label `stafeto vpn identity 1` (purpose and version), `TPM2_FlushContext`, then HKDF-SHA-256 with a zero salt and the info `stafeto vpn x25519 1`. The 32 bytes are the X25519 private key before clamping.
* Each of the two TPM calls (the random bytes, the derivation) is tried three times with a pause of 100 ms between two tries, so the pauses add up to at most 400 ms in all (`tpm_wire::probe::MAX_WAIT_MS`). A TPM that is there and fails gives the code 1 (a command failed or answered garbage) or 2 (the TPM lacks a command), and the tree then holds `/chosen/stafeto,identity-failed` and no seed.
* With no source of random bytes at all, the identity is withheld (code 3): no key and no answers.
* It prints `efi-loader: identity: public key <44 characters of base64> fingerprint <64 hex digits>`: the X25519 public key and SHA-256 of a label and that key. Both are public.
* The seed goes to `/chosen/stafeto,identity-seed` the way the boot seed does: the tree is built with 32 zeros, and the bytes are written into the tree's room as the last step.

The kernel (`boot::take_identity`) reads the identity properties of the tree with the parser of `kboot`, which records every `stafeto,identity-seed` property whatever its length (up to four) and flags a malformed tree: a seed of another length, a doubled seed, a failure code that is not 4 bytes, a doubled failure code. It moves a good seed into a page of its own, `abi::INIT_IDENTITY` (handle 5), clears every copy in the tree with volatile stores before it says anything, keeps no copy, and says on the console `identity   page state N, seed copies found: C` (the state and the number of copies of the seed the parser found, no byte of the seed; a line `identity   NOT CLEARED` follows when a found copy still holds bytes). A copy beyond the fourth or in another node of the tree is not found and not counted: the count is what the parser saw. The state comes from `abi::identity_state` (host tests): READY for one seed of 32 bytes that is not all zero; FAILED for the loader's failure code, for a malformed tree (code 6) and for an all-zero seed (code 7), with no seed in the page; NONE when the tree has no identity property. Init writes TAKEN when it has read the seed and wiped the page, so that a wiped page never reads as NONE. The page has the layout of `abi::INIT_IDENTITY`: a u32 state, a u32 code, and the 32 bytes at offset 8. Its handle has map-read and map-write rights only, so it is never given to another process by a handle; init could still map the page into a child, and init's code must not.

Where each copy of the seed is wiped, and what is not shown:

| Place | Wiped by |
|---|---|
| The TPM's HMAC answer in the loader's buffer | `erase` of the buffer in `tpm-wire` (`derive_seed`), and again at the end of `identity_seed` |
| The HMAC output and the intermediate keys of HMAC and HKDF | `erase` in `tpm-wire::derive`; `sha2` and `x25519-dalek` are built with their `zeroize` feature |
| The seed in the loader's frame | `posix_random::erase` where it lies after the patch into the tree's room (`main`); the identity is erased in place, with no `take` that would leave the bytes behind |
| The random bytes | `posix_random::erase` in `rng::mix_and_erase` after mixing |
| The loader's heap | never holds it: the tree is built with a placeholder (`firmware-tree` test `seed_heap`, with the break `break-identity-in-heap`) |
| The device tree in RAM | the kernel, `boot::take_identity_from`, every copy (kernel test `identity_seed_is_taken_and_cleared_in_the_tree`, with the break `break-identity-wipe`) |
| The identity page of init | `init::identity::take`: the 32 bytes are copied, TAKEN is stored, a barrier runs, and the key bytes are wiped, in this order (host test `a_late_reader_never_sees_ready_over_a_wiped_key`, with the break `break-identity-order`; `break-identity-keep` leaves them) |
| Init's copy in its frame | `init::identity::Key` wipes itself when it goes; init has no other copy |
| The key page that init keeps for a restart of `wgd` | wiped when the user data say `identity boot` (the key of the TPM is not used) and when no tunnel starts; kept otherwise, because a restarted `wgd` reads it |
| The copy in `wgd` | `Zeroizing`, wiped when the tunnel has been made; the key page is unmapped |

Not shown: the copies the compiler makes of a value that is returned or moved (they can lie in dead stack frames), and what the firmware's own driver keeps of the command and the answer.

Proof: `cargo xtask efi-identity` (QEMU with swtpm): the same public key over two boots of one TPM state, another on a fresh state, the same key on a machine with no RNG device (the TPM's bytes are the only source), no TPM (`identity   none`), a TPM without HMAC (code 2), and no source at all (code 3, no boot seed); every boot reaches the shell. A lookup error other than `NOT_FOUND` and a protocol that says no TPM is present cannot be made with swtpm; their mapping to the codes 4 and 5 is covered by host tests (`tpm_wire::probe::lookup_failure` and `presence_failure`). Host tests with fixed vectors computed apart from the code (`boot/tpm-wire`, the break `break-identity-label`), the parser tests of `kboot` for a malformed tree, the tests of `abi::identity_state`, the kernel test for the failure cases, `cargo xtask seed-breaks` for the breaks, and a test of init (`init_identity_page_is_for_init_alone`).

The init half is proven by `cargo xtask efi-identity vpn`: the VPN image boots through this loader under edk2 with swtpm, the fake of the metadata service gives the user data, and the user-space peer of `lib/wg` completes a handshake through a forwarded UDP port. The public key `wgd` says is the public key the loader said; it is the same over the restart of `wgd` and over a second boot of one TPM state, and a handshake completes each time; with `identity boot` the key is another and stays the same over the restart; a TPM without HMAC leaves no tunnel and a line with the reason and the way out, and with `identity boot` a tunnel on a key of the boot. `cargo xtask efi-identity break-key` boots an init that gives every instance of `wgd` a fresh key, and the probe must see it.
