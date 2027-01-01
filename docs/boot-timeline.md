# The boot timeline and the time to SSH

Where the time of a start goes, from the loader to the first SSH answer (#1002), and how long the same start takes for Linux on the same machine type.

## Stamps

Every stamp is a value of the virtual counter, CNTVCT_EL0, printed on the console. They share one scale that starts at counter zero.

| stamp | where | when |
|---|---|---|
| `efi-loader: stamp entry T hz F` | `boot/efi-loader` | first thing in the loader's `main`; `F` is the counter's frequency |
| `efi-loader: stamp files T` | loader | the kernel and the boot image are read and their digests checked |
| `efi-loader: stamp exit T` | loader | the boot services are left and the device tree is written |
| `efi-loader: stamp jump T` | loader | the caches are cleaned, the next step is the kernel |
| `init: stamp entry - T`, `init: stamp started - T` | `services/init` | init's `main` starts; every record has had its first start |
| `init: stamp held\|queued\|run\|ready RECORD T` | init | the record waits at its gate (with `after=` the services it waits for), its load is queued, its first thread starts, its first READY |
| `rc: stamp NAME SECONDS` | `/etc/rc` | the script begins, the accounts are in place, a script of `/etc/rc.d` ended; `SECONDS` is `/proc/uptime`, the same counter in steps of 10 ms |
| `rc: stamp dropbear-start SECONDS tries=N` | `/etc/rc.d/dropbear` | `/etc/resolv.conf` is written (or a minute passed): the SSH server starts |

Init keeps its stamps in memory until every record has started and prints them then, so that the console does not stretch the phases they measure. Init prints them only in the image of EC2 and its stand on QEMU (`table-aws`, `table-aws-qemu`). The kernel has no stamp: the time between the loader's jump and init's first instruction is a gap.

A service that sends no READY has a row for its load alone. The time from a record's `queued` to its `run` holds the loading of the records before it, since one worker of init loads them one at a time.

## On QEMU

```
cargo xtask boot-timeline
```

builds the image of the shell on EC2 as QEMU can run it (init's table `table-aws-qemu`, the image of `net-try`) and starts it through the EFI loader under edk2 with a data volume on a second NVMe controller. It writes to `target/boot-timeline/`:

- `console.log`: the console;
- `timeline.txt`: the table of phases, with start, length and what each waited for;
- `boot.pftrace`: the same for [Perfetto](https://ui.perfetto.dev);
- `recorded.txt`: the console with the arrival time of each line, the banner and the command.

An interval that no stamp covers is a row that starts with `gap:`. The rows of SSH are placed by the host's clock and say so: the host takes the time each line arrives, and the offset of the two clocks is the smallest difference between an arrival and the stamp on that line. A line arrives after its stamp, so a time placed this way is late by the delivery of the fastest line.

The run fails with the names of the missing phases when a stamp of the loader, init, the services `uart`, `ramfs`, `entropy`, `net`, `datadisk`, `datafs`, `layerd` and `busybox-probe`, or a step of the boot script is absent. ci runs it as `net-boot-timeline`. The deliberate break is the loader's feature `break-no-stamp`, which leaves out the stamp `files`:

```
cargo xtask boot-timeline break
```

`cargo xtask boot-timeline parse FILE` makes the table and the Perfetto file from a console taken elsewhere, such as the console output of an EC2 instance. It has the stamps alone, with no rows of SSH.

What QEMU does not tell. The guest is emulated (TCG), so its times say little about EC2. The firmware is edk2 of QEMU. The network is virtio over QEMU's user network, where EC2 has the ENA. The image has no metadata service: its `ec2-key` writes a key of the run, and the script `landing` waits for a metadata service that does not answer.

## On EC2

```
cargo xtask aws boot-time --stafeto-ami AMI [--linux-ami AMI] [--type c6g.medium] [--runs 5] [--session S]
```

starts `runs` instances of each system, one at a time, in the order stafeto, Linux, Linux, stafeto and so on, all in one session: the same instance type, subnet and zone, security group (port 22 open to the operator's address alone) and key pair. `--linux-ami` defaults to the newest Amazon Linux 2023 image for arm64. Each instance is terminated before the next starts, each has the expiry timer of [aws-bench.md](aws-bench.md#the-expiry), and the session is cleaned at the end with its images kept.

Times count from the answer of `run-instances`. The host asks for the public address every half second, then starts a new connection to port 22 every 200 ms, at most 8 in flight, and takes the first bytes `SSH-`. Then it runs `ssh ... echo` until the command ends with status 0 (`user` on stafeto, `ec2-user` on Linux). The same code serves both systems. The banner's time has a resolution of about 200 ms and the path from the Mac to the region. A banner within 200 ms of the first connection is an upper bound.

`target/aws/<session>/boot-time/report.md` has the median, the smallest and the largest of each, and every run with its raw numbers. It is written after each run. `console-<run>.log` holds the console of each stafeto instance (redacted) for `boot-timeline parse`, as far as it reached the API 30 s after the command.
