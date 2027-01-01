# The measurement of HTTP on AWS (`cargo xtask aws bench`)

A manual measurement of the stafeto image against Linux on EC2, one command, one report. The Mac method of [net-bench.md](net-bench.md) moves to AWS with the rules it learned: open-loop load at no more than half of the ceiling, a criterion for every run, an idle sample of the server. The tool runs nothing in ci: ci has no AWS account, so it builds the command and runs its host tests (`cargo test -p xtask aws`).

## What it needs

- The profile `stafeto` in `eu-central-1` (`cargo xtask aws check` says `credentials: ok`), with the permissions of the expiry below.
- The public image of stafeto (or one built with `cargo xtask aws image`), whose nginx listens on port 80 and whose SSH server takes the key of the instance from the metadata (the images of 0.6.0 and later do).
- Nothing else is installed on the Mac: the client side is packaged on the machines.

## The command

```
cargo xtask aws bench --stafeto-ami <ami> [--linux-ami <ami>] [--type c6g.medium] [--rounds 5] [--connections 64] [--no-stagger] [--rate N] [--seconds 30] [--path /index.html] [--lifetime-hours 3] [--session S]
```

The nginx settings of the two servers share `open_file_cache max=10 inactive=10s`: the limit behind it is stafeto's (a user holds 80 open files of a data volume, docs/data.md), and Linux gets the same line so that both do the same work. Results taken with `max=1000` do not compare with later ones.

`--connections` (1 to 1024, default 64) is the number of connections of every load. Above 256 the Linux server's nginx runs with 2048 `worker_connections` and 4096 open files. `--stafeto-port` (default 80) is the port of the stafeto server's nginx (8080 is `nginx-fast`), `--linux-mtu` sets the MTU of the Linux server's NIC (576 to 9001; the machines have 9001), and `--stafeto-prep-file` is a shell script that the client runs on the stafeto server over SSH before the load (for a comparison that changes the server: another number of workers, a service stopped; with `--cores` it replaces the placement below, and it has to print a line that starts with `placement: ok`). `--linux-ami` defaults to the newest Amazon Linux 2023 image for arm64. `--rounds` is 1 to 10 (the plan says 5), `--seconds` the length of an open-loop run (10 to 120), `--path` the page both servers serve (plain characters only). The command prints the table when the client has finished, writes `bench.md`, `bench.json` and the raw records under `target/aws/<session>/bench/`, and ends the session itself: the three instances, the timer, the group, the key pair and the placement group go through `clean` whatever the result was. The identifiers in the files are redacted (`ami-...`, `i-...`); the real ones stay in the journal of the session.

Check afterwards, as always: `cargo xtask aws sweep` lists nothing of the project but the public images and their snapshots.

## File sizes (#761)

Build one private image with `cargo xtask aws image --cost --llq --zc --txsum --session 7610`.
Run `cargo xtask aws bench --stafeto-ami <ami> --sizes 1k,10k,256k --linux-mtu 9001 --session 7611`.
Repeat with `--datafs --session 7612`. Each size gets a fresh pair and client, port 8080,
staggered connections and its own half-rate calibration. The first arm reads the system image
under `/etc/nginx/bench`. The second copies the selected file to `/data/bench` before serving.
Linux fetches the same bytes into its nginx tree. The client checks the response length, the
expected SHA-256 and equality across servers before measuring. This measures warmed paths.

Read `bench/bench.md` and `bench/bench.json` under `target/aws/<session>-<arm>-<KiB>/`
(arm 1 for the image, 2 for datafs). Compare p50 and p99 within each pair, with its recorded
rate, errors and allowance counters. At 40 minutes per pair the six sessions cost about
0.50 USD at the estimates below, plus image storage. Check `cargo xtask aws sweep` after use.

## Wake-up latency against Linux and PREEMPT_RT (#997)

`cargo xtask aws image --wake --session S` builds a private image whose program `tests/wake-latency` takes the power service's place (the check of the release refuses it, like the capture images). `cargo xtask aws bench --latency --stafeto-ami AMI [--type c6g.medium|c6g.large] [--session S]` starts three machines of one type that talk to nobody: the stafeto image, Ubuntu 24.04 arm64 and Debian 13 arm64 (the newest images of their owners). The command waits for their records on the consoles, writes `latency.md` and the records under `target/aws/<session>/latency/`, and ends the session through `clean`. A session of one type takes about 25 minutes of the three machines (under 0.2 USD on c6g.medium, about twice that on c6g.large, at the unverified prices of the source).

Method. One thread at a high level (Linux SCHED_FIFO 80; stafeto level 30 and level 61, below) sleeps to absolute deadlines 1 ms apart and records how late each wake-up came: stafeto with a timer of its own channel and a histogram of 1 us buckets (10 us buckets above 1 ms, a count above 10 ms) with the exact minimum, maximum and sum, Linux with `cyclictest -t1 -a0 -p80 -i1000 -m -D <s> -h 10000 -q` (clock_nanosleep to absolute deadlines, the default of cyclictest 2.x, a histogram of 1 us buckets to 10 ms). Two phases of each Linux system: 60 s idle, then 300 s under a hostile load, about 300,000 samples. The stafeto program runs seven phases (`tests/wake-latency`, `PHASES`). At level 30, the highest level of a program in init's tables and below every service (`lib/levels`: the console's driver at 60, the network service at 48 and 58, the disk and file services at 33 to 39): `boot` (60 s from the moment init starts the program, while the services still come up), `idle` (60 s, a minute after the boot), `console` (60 s with a talker at level 5 writing one console line every 100 ms) and `hostile` (300 s of the load). At level 61, the highest ceiling of a record, above every service but init, which is the place of SCHED_FIFO 80 on Linux: `high-idle`, `high-console` and `high-hostile`. The measuring thread runs there under a budget of 100 us in each millisecond, as every program of the band has to (`docs/levels.md`); each record says how often that ran out. The level-61 rows are the ones to compare with Linux; the level-30 rows show what the services cost a thread below them. Each record also lists the first 64 wake-ups later than 50 us with their time in the phase (`late_at=<ms> <us>`), and `latency.md` prints them, so a late wake-up can be laid against the console of the instance. A pause of 10 s after each record lets the console's driver write it out before the next phase. The load is the same in kind and in count for each CPU of the machine: stafeto one hog (a spinning thread) and one churn thread (a process of the most threads made and killed, and a 4 MiB memory object made and dropped, the load of rtbench 2) per CPU, all at level 5; Linux `stress-ng --cpu N --fork N --pthread N --pthread-max 128 --malloc N --malloc-bytes 4m --malloc-max 16` (SCHED_OTHER) with N the number of CPUs. The measuring thread stays on CPU 0. The Debian machine measures twice, with its stock kernel and, after it installs `linux-image-rt-arm64` (PREEMPT_RT, in the Debian archive) and reboots, with the real-time kernel, so those two rows share the userland. Ubuntu's `linux-realtime` needs an Ubuntu Pro token on arm64, which the project does not hold. No network flood is made: the pair has no third machine that could send one on the schedule of a phase.

The records are the same text for the three systems (`xtask/src/wake_latency.rs`): the keys, then a line `hist=` and lines `<us> <count>`. A percentile is the nearest rank over the buckets and shows the lower edge of the bucket it falls in; a rank above 10 ms shows the maximum. Cyclictest counts whole microseconds, so its means and buckets are truncated; the stafeto program keeps nanoseconds for the minimum, maximum and sum. Read the numbers as guest numbers under the Nitro hypervisor: interference of the host lands on every system and the figures are no bound of the hardware.

`cargo xtask wake-latency` runs the stafeto program on QEMU with phases of 1 s and 2 s and checks that the seven records read back, the counts add up, the load runs in the hostile phases only, the talker wrote lines in the console phases and no churn round fails; it makes no claim about time. `cargo xtask wake-latency --break` runs it with the measuring thread below the load, and the check must fail.

## The cost of an answer by process

`cargo xtask aws image --cost` builds a private image of the measurement of where the CPU time of an answer goes: init has its feature `cost` and the network service its feature `profile` (neither is in any other image). Init prints every 10 s, on the console, `init: cost at <ns> hz <Hz>`, then for each running record `init: cost <name> <ticks> <ticks in the kernel>` (the process's time from `object_info` PROCESS_TIME, since the process started) and `init: cost cpu<k> <since start> <idle> <kernel entries>` for each CPU, all in ticks of the counter. The network service adds `net: cost f <Hz> <frames rx> <frames tx>` (the wire's own counts), `net: cost s <passes of the switch> <their ticks> <the longest>` (the time of one pass of the ENA switch, the number W0 of the plan of the VPN), and `net: cost ts|tk <ran> <in the kernel>` for the switch thread and the stack thread, and `ena: stats` (the interrupts) comes every 10 s for good. A reader subtracts two reports. `bench` writes the console of the stafeto server to `stafeto-console-<n>.log` every five minutes and at the end (the console keeps its last 64 KiB, which a run of two rounds fits). The cost of the feature on the normal path is none: a build without it has no timer and no line.

`cargo xtask aws image --profile` builds a private image of the profile of the program counter: the kernel with the feature `stamps-pc`, everything of the `--cost` image, and the capture program (`tests/pc-capture`) in the table where the power button's service stands. The program waits until the samples taken rise above 600 a second for 8 s or more and then fall below 100 a second (the first ceiling of the plan, followed by the ceiling of the Linux server), stops the rings of the kernel, folds the samples by CPU, process, thread and address, and writes the fold to the console between `STAFETO-BEGIN profile.pcf` and `STAFETO-END profile.pcf` (gzip of stored blocks, base64, 60 characters a line), three times, 30 s apart, because the console keeps its last 64 KiB. The record is at most 40 KiB before the gzip: when the fold is longer, the addresses are cut to 16, 64, 256 bytes and so on (`shift` in the record), and the report says so. The image has no power service, so use it only with `bench` and `--try`, never as a public image. `bench --profile` polls the console of the stafeto server every 15 s for the record, and at the end runs the profile of it: the flat profile of each image (the worker, `netd` and so on) from the unstripped files of the programs (`target/aarch64-unknown-none/release/<package>`, `target/libc-so/programs/nginx-fast`), written to `profile.txt` next to `bench.md`. The serial of the process of each record of init comes from init's report (`init: cost pcserial <program> <serial>`); the POSIX processes have no serial there, and the report reads them as `nginx-fast`. The profile of the code in the shared libraries of a POSIX process is `unresolved` (the files of the libraries are not read). The sampler costs time: the runs of a session with `--profile` stay out of the medians. Build the programs and the image with `aws image --profile` and run `bench --profile` from the same tree before building anything else, since the unstripped file of a program is the one of the last build.

## Fixed-rate tail capture (#953)

For the coordinator: use a fresh private layered-root `aws image --cost
--trace-half` and `aws bench --trace-half --stafeto-ami AMI --type c6g.medium
--stafeto-port 8080 --path /mime.types --connections 64 --linux-mtu 9001
--stafeto-prep-file prep-fast-layer-1w.sh`. Keep one worker, one CPU and
identical bytes. Keep offload and sendfile settings fixed. Run five fresh
sessions per configuration, interleaving the candidate and baseline.
Keep instrumented runs separate from uninstrumented performance medians.
Each capture session runs one pair. Compare `raw_p99_us` in
`records/half-{stafeto,linux}.txt` against the scheduled p99, lag and
gaps. Check generator health and allowances independently. Discard runs
with errors, throttling or an unstable offered rate.

After a 1,024-request burst and two seconds idle, the client offers
36,700 requests/s for 15 seconds to stafeto, then the same load to Linux.
The switch anchors the cut 12 seconds after detecting the burst. The
reader must arm within one second. The retained switch suffix must contain
at least 32 HTTP arrivals within 30% of target rate through the cut and
20 complete pairs. This tolerance allows short-window burstiness and
rejects the previous ceiling. Inspect `tail.txt`, `trace.pftrace` and
`records/timeline.tl`. Replay with `cargo xtask net-trace tail FILE.tl
[-o OUT.pftrace] [--worker ID] [--datafs ID]`. Use verified kernel RUN
thread numbers for this boot; otherwise leave the numeric tracks intact.

The table ranks the slowest ceil(1%) of complete server intervals. The
client has no common packet key or calibrated clock. RX is the switch
consumer routing decision and TX is the first successful data submission
with a matching TCP acknowledgment. This excludes NIC completion and
client time. Assume one client IP, IPv4, one request per segment and
HTTP/1 without pipelining. Match client port and low 16 bits of request
end sequence; repeated pending keys are ambiguous. Segmentation, loss,
key reuse and incomplete boundary requests can bias the sample. Report
the counts and compare many cuts before drawing conclusions.

Each highlighted interval includes concurrent work. Switch time requires
the RUN thread at pass entry. Worker and datafs totals are scheduled
residency including unmarked kernel work. IRQ gaps and WFI use explicit
markers. Timer means WFI followed by the virtual timer interrupt. Budget
labels identify sampled passes with an overrun or depletion; exact
replenishment stalls and worker round boundaries remain unobserved.
These are correlations. Confirm each hypothesis by changing one setting
and repeating the paired measurements.

`cargo xtask trace-tail` uses the same arming path with a synthetic
200/s QEMU writer. Replay `target/tail.tl` with `--probe`. The injected
request must rank in the slowest group with at least 1 ms on the switch.
The `xtask` features `break-tail-budget`, `break-tail-timer` and
`break-tail-switch` exercise the synthetic attribution tests.

## Server timeline

Pair `cargo xtask aws image --trace` with `cargo xtask aws bench --trace --stafeto-ami AMI`. Use a separate session from `--profile` and `--diag`. The layered-root image gives the power service's table slot to the level-2 reader. It uses the kernel's binary `stamps` feature. The program streams cover the ENA switch and network stack steps. nginx worker interiors remain outside this capture.

**Private bench only. Never publish a trace image.** Losing the power service means EC2 stop becomes a forced stop. The release check refuses both capture programs (`--profile` and `--trace`). Publication outside the tool is manual and remains the operator's responsibility.

Before the 15 s stafeto calibration ceiling the client sends 1,024 warm-up requests and leaves two seconds idle. The ENA switch marks the first 256 RX frames within a quarter second. The reader must arm within one second of that mark. Both producers stop at mark plus 12 s, about ten seconds into calibration. A late reader fails the capture. Once armed it can stay asleep through saturation; after draining it restores the running gates. Other bursts during setup could trigger the mark early. Keep the bench link dedicated to calibration.

`bench --trace` checks the retained switch RX frame count from the first retained switch stamp through the deadline, including trailing silence. A rate below one quarter of `ceiling_stafeto` in requests/s fails the run. The factor leaves room for batching and variation over the short tail; it is a quiet-window check. Keep the raw record to investigate rejections. Switch starts carry the interrupt flag. Ends carry RX and TX count differences capped at 32,767 each and the request for another step (`more`).

One snapshot fits in 28 KiB before stored gzip and base64. The guest divides the space equally among CPUs and three program streams (593 records each on one CPU), keeps the latest complete records from the armed interval and leaves unused shares empty. Compare streams only where their tails overlap. The reader repeats the same `timeline.tl` part three times, 30 seconds apart. The host checks the console framing, gzip and [timeline record](debugging.md#capture-a-deadline-on-qemu), saves `bench/records/timeline.tl` and `bench/trace.pftrace` and skips throughput medians. A missing record fails the run. Retain these files with the raw measurements.

## The machines

Three machines of one type (`c6g.medium`, one vCPU, no credits and so no credit specification in its launch, so a run does not depend on what an instance did before) in one subnet, one availability zone and one cluster placement group, at fixed private addresses:

| machine | image | what it does |
|---|---|---|
| stafeto server | the image under test | its own nginx on port 80; no public address |
| Linux server | Amazon Linux 2023, nginx from its repository, one worker for each CPU, `access_log off`, `sendfile off` | serves the bytes it fetched from the stafeto server, so the two serve one file by its SHA-256 |
| client | Amazon Linux 2023 | runs the whole measurement from its user data |

The group of the session lets its members talk to each other on every port and lets the Linux server and the client out on TCP 80 and 443 and UDP 53, to install packages; nothing comes in from outside. The stafeto server has no way out. The client reaches the servers by SSH with the key pair of the session (its private key is in the user data of the client, and `clean` removes the file) to read their CPU, and returns every result on its serial console as a record of `cargo xtask aws neighbour`, so no port is open to the Mac.

The Linux server is the distribution's nginx with one worker for each CPU and the other settings of `tools/nginx/nginx.conf`, the file of the stafeto image (`sendfile off`, `tcp_nodelay on`, `keepalive_timeout 65`, `keepalive_requests 100000000`, `output_buffers 2 32k`, the same file cache); the nginx of the stafeto image is another build, and the report lists the settings and the version the Linux server has. Only the bodies of the two pages are compared by SHA-256: the headers differ (`Server`, `Date`, `ETag`, `Last-Modified`), so a few bytes of every answer differ.

## The method

1. **Setup.** The client waits until both servers answer 200 for the page, checks that the SHA-256 of the two pages is the same and that SSH reaches both, and records the versions.
2. **Ceilings and the rate.** `h2load --h1 -c64 -t1 -m1 -D 15` against each server (once for the plan, and again in every round): 64 connections, one request in flight on each, as fast as the server answers (the ceiling in requests a second). The open-loop rate of the whole session is half of the lower ceiling, rounded down to a hundred. Both systems get the same rate, so their latencies compare. `--rate N` (100 to 1,000,000) gives the rate in the command, so that two sessions with two images offer the same load.
3. **Rounds.** Round 1 runs stafeto and then Linux, round 2 Linux and then stafeto, and so on for `--rounds` rounds, so a drift of the machines falls on both. For each system of a round: a warm-up run of 5 s at the rate, an idle sample of 10 s (the CPU the server uses with no load), the ceiling, then the open-loop run of `--seconds` seconds.
4. **The open-loop run.** `h2load --h1 -c64 -t1 -m1 --rps=<rate/64> -r <k> --rate-period=1ms -n <rate x seconds> --log-file` uses one timer per connection. `--connections N` selects 1 to 1024 connections (default 64). The connections open `k = ceil(rate/1000)` per millisecond, and no more than the connections of the run, to spread their timers. A run that made no request puts the last lines of `h2load` in its record, and `bench.md` lists them. Python sorts the tab-separated starts. The schedule is `t0 + i / rate`, where the least late request sets `t0` ([net-bench.md](net-bench.md)). Scheduled latency adds the start delay to the measured time from send to response. This includes waiting behind a slow answer on a connection with one request in flight. `h2load` sets the period of a connection's timer to `max(10 ms, 1 / rps)`, so at 573 requests a second for each connection (36,700 over 64) every connection owes about six requests at each of its 10 ms ticks, and the 37 connections opened in one millisecond tick together: the server of the second tail capture (20.12) saw no request for 4.4 to 6.7 ms and then a burst of 4 to 5 ms at about 86,000 a second, every 10 ms, in all eighteen gaps of the six cuts. The fixed-rate loads therefore open one connection a millisecond (`-r 1`), so the timers fall on the ten milliseconds of the period about evenly, and the first and last 200 ms stay out of every number; `plan.txt` records `stagger=1`. The opening may stall for longer. The stall is made of the requests that took 20 to 100 ms from their send: it begins with such a request within 200 ms of the first request and takes in every later one that starts within 100 ms of its end so far. The requests of the whole stall stay out, up to 1 s of the run; the record names the end as `skip_head_us`. A request over 100 ms is a lost segment or answer and takes no part. `--no-stagger` opens them `k` a millisecond. The record of each fixed-rate run keeps the requests that took over 20 ms from their send (`slow_count`, and `slow_requests` as `start:microseconds`, the first 3000): `h2load` logs no connection, so the requests in flight at the same time tell whether a stall held many of them.
5. **CPU.** `/proc/stat` of the server before and after the open-loop run, over SSH, on both systems.
6. **ENA.** `ethtool -S` of the client (both systems have it) and of the Linux server before and after the run, the counters `*_allowance_exceeded`. Only the counters of the client mark a run; the Linux server's are recorded in the JSON, and the stafeto server has no `ethtool` to read. The command prints a warning, and writes it under the report, for each run in which an allowance counter rose and when the load is above the baseline bandwidth of the server's or the client's type ([performance.md](performance.md#network-baseline)). The client also reads its own allowance counters once a second during the open load. The report lists every answer over 100 ms with its time and the counters that rose around it, and adds a line when answers were lost in a run below the baseline in which no counter that was read moved. A stafeto server's counters are on its console only.
7. **TCP recovery.** `nstat -az` on the client and on the Linux server before and after the open-loop run: `TcpRetransSegs`, `TcpExtTCPTimeouts` and `TcpExtTCPLossProbes`. They explain a single long request (a lost segment waits for its timer). The stack of the stafeto server keeps no such counters, so a lost request shows in the client's counters and a lost answer of the stafeto server shows in none of them.
8. **The request after idle.** After the last round the client waits a minute with no load and asks each server for the page once. `bench.md` gives the status and the time, and the command ends with an error when the stafeto server did not answer 200.

## What the numbers mean

`bench.md` and `bench.json` give p50, p90, p99, p99.9 and max in microseconds. Nearest rank selects sorted request number `ceil(N * p / 100)` starting at one. Normal, `--profile` and `--connections` runs report both scheduled and measured latency. The original JSON percentile fields are scheduled; `measured` holds the second distribution. The client pools exact counts by latency value per system across all rounds, including marked runs (`pooled_all_runs`). The separate medians table uses its existing mark filter.

`max_gap_us` is the longest interval between consecutive request starts. A gap strictly above `generator_line_us = 10000 + 4000000 / rate` marks the run. `--diag` uses closed-loop `h2load --log-file` on each port and connection count. It reports measured latency and the gap for each combination. Scheduled latency and the generator threshold have no meaning there. Older records without request data retain the original summary; missing percentiles appear as `-` or `null`.

| column | meaning |
|---|---|
| ceiling req/s | requests a second the server answers with 64 connections and one request in flight on each (closed loop). Latency under it is queueing and means nothing |
| answers | requests that came back in the open-loop run; the run asks for rate x seconds |
| p50, p90, p99, p99.9, max ms | latency from the actual send to the response; `refused` in a run that missed its schedule |\n| behind p50, p99, max ms | how late after its time on the schedule a request was sent |
| client, server TCP r/t/p | segments sent again, retransmission timeouts and tail loss probes of that side in the open-loop run; `-` where the side has no counters |
| CPU us/answer | the busy time of the server (every `/proc/stat` field but idle and iowait, on all its CPUs) in the run, divided by the answers: the CPU one answer costs. The clock has 10 ms ticks, and the run is 30 s or more, so the resolution is a few tenths of a percent. The two reads over SSH take part of a second beside the run |
| idle CPU % | the share of one CPU the server uses in the 10 s with no load: what the system costs when it does nothing |
| marks | `errors`: a failed answer or one that is not 2xx. `throttled`: an `*allowance_exceeded` counter of the client's ENA grew in the run. `saturated`: fewer than 95 % of the asked answers came, or `h2load` took more than 105 % of the asked time (the schedule fell behind). `generator`: the largest gap between the starts of two neighbouring requests of the whole run, less four intervals of the rate, is above 10 ms, so the generator stalled (the rule of [net-bench.md](net-bench.md) with a line of 10 ms: the client is one vCPU, where the gap of a clean run is 2.5 to 6.7 ms and the 0.5 ms of the Mac marked every run; the staggered opening of the connections keeps the timers of the 64 connections from firing together, which would make the gap large every run). `schedule`: more than one request in 100 was sent over 10 ms late, one period of the timer of a connection; no latency of such a run is shown. `server loss` takes the place of `schedule` when the client sent tail loss probes in the run: a lost request or answer holds its connection until the probe, and the requests behind it leave late; the latency from the schedule of such a run is shown, the latency from the send is not |

A marked run stays in the table and out of the medians (when every run of a system is marked, its medians are over all its runs and a line says so). The second table has the median of each number over the unmarked runs of a system and the ratio of stafeto to Linux (below 1 means that stafeto is lower: lower latency, lower CPU per answer; above 1 on the ceiling means that stafeto answers more).

The CPU column divides by the answers of the open-loop run, and the two reads of `/proc/stat` over SSH fall just outside it.

Not claimed: the numbers are for this type, this zone, this page and this day. A page of one file stands for no site. The report is a table, and a sentence that says "faster" needs a table that says so.

## An example of the output

From the fixture of the host tests (`xtask/src/aws_bench_console.txt`; the numbers are made up to fit the shape and measure nothing):

```
| round | system | ceiling req/s | answers | p50 ms | p90 ms | p99 ms | p99.9 ms | max ms | behind p50 ms | behind p99 ms | behind max ms | client TCP r/t/p | server TCP r/t/p | CPU us/answer | idle CPU % | marks |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | stafeto | 9100 | 120000 | 0.70 | 1.10 | 1.90 | 3.40 | 5.20 | 0/0/0 | - | 1.70 | 150.0 | 2.50 |  |
| 1 | linux | 8200 | 120000 | 0.65 | 0.90 | 1.50 | 2.60 | 4.10 | 0/0/0 | 0/0/0 | 1.40 | 175.0 | 3.00 |  |
| 2 | linux | 8190 | 120000 | 0.66 | 0.91 | 1.52 | 2.65 | 4.30 | 0/0/0 | 0/0/0 | 1.42 | 174.2 | 3.10 |  |
| 2 | stafeto | 9051 | 120000 | 0.71 | 1.12 | 1.95 | 3.50 | 5.60 | 0/0/0 | - | 1.75 | 151.7 | 2.40 |  |
```

## The cost

Prices of 2026-12-24 for `eu-central-1`, Linux on demand, in USD an hour (the table of types in `xtask/src/aws.rs`, read from the Pricing API on 2026-12-24; read the price list before a run that matters and change the table and `PRICE_IPV4`):

| item | rate |
|---|---|
| 3 x `c6g.medium` | 3 x 0.0388 = 0.1164 |
| 2 public IPv4 addresses (the client and the Linux server) | 2 x 0.005 = 0.0100 |
| 20 GiB of gp3 (the root volumes of the three machines) | 0.0026 |
| the session | about 0.129 |

The method needs about 45 minutes with the boot of the machines and the packages: about 0.09 USD. The lifetime (3 hours by default, 12 at most) sets the most a session can cost, 0.37 USD at the default. Traffic inside the zone is free. The command prints its own estimate from the time it ran.

## Runs on 1 to 8 cores (#1283)

`bench --cores N` starts both servers with N cores of one thread each (`run-instances` CPU options), and the load generator with all of its own. It takes `--type` (a type of 8 vCPUs: `c6g.2xlarge`, `c6gn.2xlarge`, `c7g.2xlarge`), `--client-type` (`c6gn.4xlarge`), `--client-threads` for `h2load`, `--stafeto-port 8080` and the image of `aws image --all-cpus`, which is private. With `--stafeto-port 80` the server's plain nginx answers, as the image ships it. `--no-linux` starts no Linux server: stafeto is measured alone, and the report says that no comparison was made. `--no-stafeto --page-file F` starts no stafeto server: Linux is measured alone and serves the file `F`, so two runs one after the other fit a vCPU limit that two servers and a load generator pass. A run that has a stafeto server keeps the page it served as `records/page.bin`, the `F` of the second run. The report gives the busy percent of each CPU of the load generator for both kinds of load, which shows how close the generator is to its own limit. The client's script travels in the user data gzipped, behind a few lines that unpack it.

`--obj-watch` measures the lock `OBJ` under the load. It takes the image of `aws image --obj-watch` (private): a kernel with `smp-measure`, and in the place of the power button's service a program that, while CPU 0 has load, has the kernel reset and print its counters in windows of 10 s. The client marks the server's console where each load begins and ends, and the report gives, for each of the two kinds of load, the takes of `OBJ` for one answer (also round by round), the hold of one take, the share of time the lock is held, the share of kernel time spent waiting, the kernel's share of all CPU time, the same for each CPU and by kind of section. Both numbers of a window come from one run: the answers are the window's length times that run's ceiling, or the answers it gave over its time. A window whose report is not whole (lost records of the kernel log, a missing line of CPU 0, takes by CPU and by kind that differ) is refused and counted. The ceiling load lasts 30 s in such a run, so that a whole window lies inside it. The count costs time: run the same settings without `--obj-watch`, with `--long-ceiling`, in the same session and set the two ceilings and CPU 0 loads side by side; within 5 % the shares stand as they are, above that they are upper bounds.

The placement is set and recorded on both sides. stafeto: the network service and its switch stay on CPU 0, the other services on CPUs 0 and 1 (init's table), and `tools/aws/prep-fast-cores.sh`, run over SSH before the load, gives nginx-fast N-1 workers on CPUs 1 to N-1, one each, from 3 cores on, 2 workers on CPUs 0 and 1 when N is 2 (on a c6g.large that answered 173,681 requests a second, one worker 100,918), and one worker on CPU 0 when N is 1; the run stops unless the script reads that placement back from `/proc`. Linux: `worker_processes N` with `worker_cpu_affinity auto`, the interrupts where the distribution puts them. So Linux has N workers; stafeto has N of them on 1 and 2 cores, and from 3 cores on N-1 and a core for its network service: the same cores, each system using them its own way. Each record has the CPU every worker last ran on (a stafeto image runs nginx and nginx-fast, and the record names the workers of both) and the busy percent of every CPU in the closed-loop and the open-loop run, and `bench.md` shows them beside the ceiling and the p99, with the least and the most over the runs. The two c6g.large rates in this paragraph are about 6.5 and 3.8 Gbit/s of answers, above the type's baseline of 0.75 Gbit/s, and no allowance counter covers a closed-loop run ([performance.md](performance.md#network-baseline)).

`aws image --all-cpus --break-idle-fence` builds the network service without the full barrier before it reads a consumer's sleep flag (#786), and `bench --wake-counts` has the server process say every second how many of its sleeps ran to the deadline with a frame already waiting (`deadline_found` in the lines `fast: wakes` of its console), which is what a lost wake looks like. Compare the two images; a run of the break that shows no rise proves nothing about the barrier.

A session refuses an instance that would take its live instances past 2 USD an hour, addresses included (the table of types in `xtask/src/aws.rs` has the prices and their date).

## The expiry

Every instance that `cargo xtask aws` starts, `bench` and every other command, ends by itself.

- It is launched with `InstanceInitiatedShutdownBehavior=terminate`: a shutdown from inside, which a hung or crashed guest cannot do anyway, ends the instance and does not leave it stopped.
- It carries the tag `expires` (a UTC time: `--lifetime-hours` for `bench` and `boot --try`; 2 hours by default, or the time a `boot` or `pair` waits for and half an hour more when that is longer, so the timer never cuts a command off). The Linux machines of `bench` also run `shutdown -h +<lifetime>` from their user data, a limit that needs no AWS call and ends the instance because its shutdown terminates.
- Its session has a schedule group `stafeto-<session>` of EventBridge Scheduler, tagged `project=stafeto` and `session=<id>` like every resource of the session and journaled before it is made, and one one-time schedule in it, `at(<expires>)`, whose target is the universal target `aws-sdk:ec2:terminateInstances` with the instance. The instance is terminated at its `expires` whatever the guest, the Mac or the session is doing: a killed command, a closed laptop, a lost network. The schedule is made as soon as the instance exists; when it cannot be made the instance is terminated and the command fails. `clean` deletes the schedules of the group one by one and then the group, after the instances (a denied call is reported with the permission it lacked, `scheduler:DeleteSchedule` for one), and keeps it when an instance of the session could not be removed, since the timer is then what ends that instance. The three machines of `bench` are three launches (two images); a launch that finds no capacity in the placement group is made again up to three times, 30 s apart.

The choice of a schedule over a CloudWatch alarm: an alarm acts on a metric, and no metric of an instance says that a time has come; a schedule is the time itself, costs nothing at this volume (the free tier of Scheduler is 14 million invocations a month) and needs no agent in the guest, which the stafeto image has not.

The sweep at the start. Every command of `cargo xtask aws` begins with a listing of the instances of the project that carry an `expires`: it prints each one that is past it, and each running one that has no schedule `terminate-<id>` (a command that died between the launch and the timer), and deletes nothing. A command that starts a session (every one but `check`, `clean` and `sweep`) then stops with an error while any is there; give it `--clean-stale` to terminate them first (only the ones a journal of `target/aws/` holds: the guard that every delete passes; the deletes go in a journal named by the clock). A past instance that no journal holds is listed, refused and left for you to remove by hand, as `sweep` does. A stale instance means that its timer did not fire or was never made, so it is worth a look before the next session.

### The permissions

The tool needs, besides what it needed before (EC2 in the region), the following. All of it is in [aws-expiry-role.yaml](aws-expiry-role.yaml), a CloudFormation template that the owner deploys once and that names the user of the profile:

- The role `stafeto-expiry`, trusted by `scheduler.amazonaws.com` (for this account only, and only for the schedule groups `stafeto-*` of this region), allowed `ec2:TerminateInstances` on instances tagged `project=stafeto` and nothing else.
- `aws check` does not test the expiry permissions: a test needs `iam:SimulatePrincipalPolicy` or a created schedule. After a stack update, the owner confirms them by one short session (`cargo xtask aws boot --try`, then `cargo xtask aws clean`): `clean` names the scheduler permission that a denied call lacked.
- For the user of the profile: `iam:GetRole` and `iam:PassRole` on that role alone (and `iam:PassedToService` is `scheduler.amazonaws.com`); `scheduler:CreateScheduleGroup`, `GetScheduleGroup`, `DeleteScheduleGroup`, `CreateSchedule`, `GetSchedule`, `DeleteSchedule`, `TagResource` and `ListTagsForResource` on the groups `stafeto-*` and their schedules; `scheduler:ListScheduleGroups` and `ListSchedules` (the sweep reads them to find an instance with no timer; no resource scoping exists for them); `ec2:CreatePlacementGroup` and `DeletePlacementGroup` on `placement-group/stafeto-bench-*` and `ec2:DescribePlacementGroups` for the cluster placement group of `bench`.

Without the role no instance starts: the tool reads it before the launch and says what is missing.
