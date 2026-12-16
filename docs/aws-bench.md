# The measurement of HTTP on AWS (`cargo xtask aws bench`)

A manual measurement of the stafeto image against Linux on EC2, one command, one report. The Mac method of [net-bench.md](net-bench.md) moves to AWS with the rules it learned: open-loop load at no more than half of the ceiling, a criterion for every run, an idle sample of the server. The tool runs nothing in ci: ci has no AWS account, so it builds the command and runs its host tests (`cargo test -p xtask aws`).

## What it needs

- The profile `stafeto` in `eu-central-1` (`cargo xtask aws check` says `credentials: ok`), with the permissions of the expiry below.
- The public image of stafeto (or one built with `cargo xtask aws image`), whose nginx listens on port 80 and whose SSH server takes the key of the instance from the metadata (the images of 0.6.0 and later do).
- Nothing else is installed on the Mac: the client side is packaged on the machines.

## The command

```
cargo xtask aws bench --stafeto-ami <ami> [--linux-ami <ami>] [--type c6g.medium] [--rounds 5] [--seconds 30] [--path /index.html] [--lifetime-hours 3] [--session S]
```

`--linux-ami` defaults to the newest Amazon Linux 2023 image for arm64. `--rounds` is 1 to 10 (the plan says 5), `--seconds` the length of an open-loop run (10 to 120), `--path` the page both servers serve (plain characters only). The command prints the table when the client has finished, writes `bench.md`, `bench.json` and the raw records under `target/aws/<session>/bench/`, and ends the session itself: the three instances, the timer, the group, the key pair and the placement group go through `clean` whatever the result was. The identifiers in the files are redacted (`ami-...`, `i-...`); the real ones stay in the journal of the session.

Check afterwards, as always: `cargo xtask aws sweep` lists nothing of the project but the public images and their snapshots.

## The machines

Three machines of one type (`c6g.medium`, one vCPU, no credits, so a run does not depend on what an instance did before) in one subnet, one availability zone and one cluster placement group, at fixed private addresses:

| machine | image | what it does |
|---|---|---|
| stafeto server | the image under test | its own nginx on port 80; no public address |
| Linux server | Amazon Linux 2023, nginx from its repository, one worker for each CPU, `access_log off`, `sendfile on` | serves the bytes it fetched from the stafeto server, so the two serve one file by its SHA-256 |
| client | Amazon Linux 2023 | runs the whole measurement from its user data |

The group of the session lets its members talk to each other on every port and lets the Linux server and the client out on TCP 80 and 443 and UDP 53, to install packages; nothing comes in from outside. The stafeto server has no way out. The client reaches the servers by SSH with the key pair of the session (its private key is in the user data of the client, and `clean` removes the file) to read their CPU, and returns every result on its serial console as a record of `cargo xtask aws neighbour`, so no port is open to the Mac.

The Linux server is the distribution's nginx with settings of its own (`worker_processes auto`); it is the Linux of the same size, and the nginx of the stafeto image is another build. The report names its version and its kernel.

## The method

1. **Setup.** The client waits until both servers answer 200 for the page, checks that the SHA-256 of the two pages is the same and that SSH reaches both, and records the versions.
2. **Ceilings and the rate.** `h2load --h1 -c64 -t1 -m1 -D 15` against each server: 64 connections, one request in flight on each, as fast as the server answers (the ceiling in requests a second). The open-loop rate of the whole session is half of the lower ceiling, rounded down to a hundred. Both systems get the same rate, so their latencies compare.
3. **Rounds.** Round 1 runs stafeto and then Linux, round 2 Linux and then stafeto, and so on for `--rounds` rounds, so a drift of the machines falls on both. For each system of a round: a warm-up run of 5 s at the rate, an idle sample of 10 s (the CPU the server uses with no load), the ceiling again, then the open-loop run of `--seconds` seconds.
4. **The open-loop run.** `h2load --h1 -c64 -t1 -m1 --rps=<rate/64> -n <rate x seconds> --log-file` (a fixed schedule on each of the 64 connections; the load generator is `h2load` of the nghttp2 package, the tool of the loads W4 and W5 of the Mac method). `h2load` writes the start and the length of every request to its log, and a few lines of Python (`hdrhistogram` from PyPI) put the lengths into an HdrHistogram of three significant digits: p50, p90, p99, p99.9 and the longest.
5. **CPU.** `/proc/stat` of the server before and after the open-loop run, over SSH, on both systems.
6. **ENA.** `ethtool -S` of the client and of the Linux server before and after the run, the counters `*_allowance_exceeded`. The stafeto server has no `ethtool` and its counters are not read.

## What the numbers mean

| column | meaning |
|---|---|
| ceiling req/s | requests a second the server answers with 64 connections and one request in flight on each (closed loop). Latency under it is queueing and means nothing |
| answers | requests that came back in the open-loop run; the run asks for rate x seconds |
| p50, p90, p99, p99.9, max ms | latency from the start of a request to the end of its answer, from the HdrHistogram. The generator is open loop, so a slow answer does not delay the next request and the tail is not hidden |
| CPU us/answer | the busy time of the server (every `/proc/stat` field but idle and iowait, on all its CPUs) in the run, divided by the answers: the CPU one answer costs. The clock has 10 ms ticks, and the run is 30 s or more, so the resolution is a few tenths of a percent. The two reads over SSH take part of a second beside the run |
| idle CPU % | the share of one CPU the server uses in the 10 s with no load: what the system costs when it does nothing |
| marks | `errors`: a failed answer or one that is not 2xx. `throttled`: an `*allowance_exceeded` counter of the ENA grew in the run. `saturated`: fewer than 95 % of the asked answers came. `generator`: the largest gap between the starts of two neighbouring requests, less four intervals of the rate, is above 0.5 ms, so the generator stalled (the rule of [net-bench.md](net-bench.md)) |

A marked run stays in the table and out of the medians. The second table has the median of each number over the unmarked runs of a system and the ratio of stafeto to Linux (below 1 means that stafeto is lower: lower latency, lower CPU per answer; above 1 on the ceiling means that stafeto answers more).

Not claimed: the numbers are for this type, this zone, this page and this day. A page of one file stands for no site. The report is a table, and a sentence that says "faster" needs a table that says so.

## An example of the output

From the fixture of the host tests (`xtask/src/aws_bench_console.txt`; the numbers are made up to fit the shape and measure nothing):

```
| round | system | ceiling req/s | answers | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | CPU us/answer | idle CPU % | marks |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | stafeto | 9100 | 120000 | 0.70 | 1.10 | 1.90 | 3.40 | 5.20 | 150.0 | 2.50 |  |
| 1 | linux | 8200 | 120000 | 0.65 | 0.90 | 1.50 | 2.60 | 4.10 | 175.0 | 3.00 |  |
| 2 | linux | 8190 | 120000 | 0.66 | 0.91 | 1.52 | 2.65 | 4.30 | 174.2 | 3.10 |  |
| 2 | stafeto | 9051 | 120000 | 0.71 | 1.12 | 1.95 | 3.50 | 5.60 | 151.7 | 2.40 |  |
```

## The cost

Prices of 2026-12-17 for `eu-central-1`, Linux on demand, in USD an hour (the Pricing API is not allowed to the profile, so they are not read from the price list: the `t4g.small` value is the one in `xtask/src/aws.rs`, and the `c6g.medium` value is scaled from it by the ratio of the two types in `us-east-1`; read the price list before a run that matters and change the constants `PRICE_BENCH` and `PRICE_IPV4`):

| item | rate |
|---|---|
| 3 x `c6g.medium` | 3 x 0.0372 = 0.1116 |
| 2 public IPv4 addresses (the client and the Linux server) | 2 x 0.005 = 0.0100 |
| 20 GiB of gp3 (the root volumes of the three machines) | 0.0026 |
| the session | about 0.124 |

The method needs about 45 minutes with the boot of the machines and the packages: about 0.09 USD. The lifetime (3 hours by default, 12 at most) sets the most a session can cost, 0.37 USD at the default. Traffic inside the zone is free. The command prints its own estimate from the time it ran.

## The expiry

Every instance that `cargo xtask aws` starts, `bench` and every other command, ends by itself.

- It is launched with `InstanceInitiatedShutdownBehavior=terminate`: a shutdown from inside, which a hung or crashed guest cannot do anyway, ends the instance and does not leave it stopped.
- It carries the tag `expires` (a UTC time: the lifetime of the command, `--lifetime-hours` for `bench` and `boot --try`, 2 hours by default).
- Its session has a schedule group `stafeto-<session>` of EventBridge Scheduler, tagged `project=stafeto` and `session=<id>` like every resource of the session and journaled before it is made, and one one-time schedule in it, `at(<expires>)`, whose target is the universal target `aws-sdk:ec2:terminateInstances` with the instance. The instance is terminated at its `expires` whatever the guest, the Mac or the session is doing: a killed command, a closed laptop, a lost network. The schedule is made as soon as the instance exists; when it cannot be made the instance is terminated and the command fails. `clean` deletes the group (and with it the schedules) after the instances.

The choice of a schedule over a CloudWatch alarm: an alarm acts on a metric, and no metric of an instance says that a time has come; a schedule is the time itself, costs nothing at this volume (the free tier of Scheduler is 14 million invocations a month) and needs no agent in the guest, which the stafeto image has not.

The sweep at the start. Every command of `cargo xtask aws` begins with a listing of the instances of the project that carry an `expires`: it prints each one that is past it and deletes nothing. A command that starts a session (every one but `check`, `clean` and `sweep`) then stops with an error while any is there; give it `--clean-stale` to terminate them first (only the ones a journal of `target/aws/` holds: the guard that every delete passes). A past instance that no journal holds is listed, refused and left for you to remove by hand, as `sweep` does. A past instance means that its timer did not fire or was never made, so it is worth a look before the next session.

### The permissions

The tool needs, besides what it needed before (EC2 in the region), the following. All of it is in [aws-expiry-role.yaml](aws-expiry-role.yaml), a CloudFormation template that the owner deploys once and that names the user of the profile:

- The role `stafeto-expiry`, trusted by `scheduler.amazonaws.com` (for this account only), allowed `ec2:TerminateInstances` on instances tagged `project=stafeto` and nothing else.
- For the user of the profile: `iam:GetRole` and `iam:PassRole` on that role alone (and `iam:PassedToService` is `scheduler.amazonaws.com`); `scheduler:CreateScheduleGroup`, `GetScheduleGroup`, `DeleteScheduleGroup`, `CreateSchedule`, `TagResource` and `ListTagsForResource` on the groups `stafeto-*` and their schedules; `scheduler:ListScheduleGroups` (no resource scoping exists for it); `ec2:CreatePlacementGroup`, `DeletePlacementGroup` and `DescribePlacementGroups` for the cluster placement group of `bench`.

Without the role no instance starts: the tool reads it before the launch and says what is missing.
