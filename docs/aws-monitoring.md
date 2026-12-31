# Monitoring a stafeto instance on AWS

What an operator sees of a stafeto instance on EC2, what the image reports with no agent at all, and how to prepare an account for the opt-in reporter `cwrelay` that comes with 0.10.0. The numbers and the limits of the AWS services are those of the AWS documentation on 20 December 2026; check the linked pages before you rely on one.

## What every image has with no agent

Nothing in the image has to run for these. They work on every stafeto image on a Nitro instance type (t4g, c6g and the like).

- **Status checks.** EC2 runs a system check (the host) and an instance check, which sends ARP requests to the network interface of the instance; any system that answers ARP passes it. A failure raises the metric `StatusCheckFailed_System` or `StatusCheckFailed_Instance` in the namespace `AWS/EC2` ([status checks](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitoring-system-instance-status-check.html)). `aws ec2 describe-instance-status --instance-ids ID` shows the current state.
- **Automatic recovery.** Simplified automatic recovery is on by default for the supported types, t4g and c6g among them. When the system check fails, EC2 moves the instance to another host with the same instance ID, addresses and volumes; memory is lost, so a stafeto instance boots again and its files in RAM are gone ([recovery](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-configuration-recovery.html)). It does nothing for a failed instance check.
- **Starts in a row.** After several starts less than 10 minutes apart the loader pauses before the next one, and from the ninth it asks for the console alone and the safe mode in turn ([debugging.md](debugging.md), "Starts in a row"). The network interface is not up during a pause, so the instance check fails; it also fails in the console mode, out of which a reboot from an alarm or the API leads to the safe mode with the network. An Auto Scaling group waits some minutes and then replaces the instance. Automatic recovery looks at the system check and takes no part. Give an alarm of your own with a reboot action at least 5 minutes: a shorter one restarts the machine in the middle of a pause, the number does not grow then, and after 10 minutes the count is 1.
- **Console output.** `aws ec2 get-console-output --instance-id ID --latest --output text` returns the most recent 64 KiB of the serial console, which is where the kernel and every service write. `--latest` gives the current output on Nitro types at any time ([GetConsoleOutput](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetConsoleOutput.html)). `cargo xtask aws boot` and `bench` use this path.
- **Console input.** `uart` takes the bytes typed or pasted on the receive interrupt of the port (the FIFO of 16 bytes raising it at 8) and polls the port every 10 ms beside it, so a line that says nothing leaves the poll, which loses bytes of a paste past the FIFO. The line is unproven until a session on EC2: the SPCR names GSIV 37 for the port, and the `_PRT` of the DSDT routes the PCI function the SPCR names beside it (bus 0, device 1) to 36. The driver says `uart: input came on the port's interrupt` once, at the first interrupt that finds input; a console that took a paste and has no such line runs on the poll. After 64 interrupts in a row with no input, or a status register that reads 0xFF, the driver lets the line go and says `uart: the port's line brings no input, polling alone`. A machine that refuses the binding starts the console without it, and init says `init: uart irq: no interrupt`. A host test carries 1 KiB at line rate through a model of the port; the interrupt has not been tried on EC2.
- **Serial console.** The EC2 Serial Console connects to the same serial port. While a session is connected, nothing is recorded for `get-console-output` ([troubleshooting](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/troubleshoot-unreachable-instance.html)); close the session before you read the output.
- **A reboot alarm.** For a failed instance check, an alarm on `StatusCheckFailed_Instance` with the action `arn:aws:automate:REGION:ec2:reboot` restarts the instance ([reboot action](https://aws.amazon.com/blogs/aws/new-amazon-cloudwatch-action-reboot-ec2-instance/)). The stack below creates it. How fast a stafeto instance comes back after the reboot request is measured with the 0.10.0 probes and is not yet recorded here.
- **Basic EC2 metrics.** CPU, network and EBS counters of the instance, at five-minute resolution, free. They are the view of the host; the guest reports no more unless `cwrelay` is switched on.

## The stack

`tools/aws/cloudwatch-monitoring.yaml` is a CloudFormation template for the account side of monitoring. It creates:

- an IAM role for `ec2.amazonaws.com` and its instance profile, with write-only actions: `logs:CreateLogStream` and `logs:PutLogEvents` on the console log group (and on the spans log group when traces are on), `cloudwatch:PutMetricData` when metrics are on, and `xray:PutTraceSegments` when traces are on. There is no read action and no `logs:CreateLogGroup`. `PutMetricData` and `PutTraceSegments` take no resource ARN, so their statements use `Resource: "*"`;
- the log group of the console (`/stafeto/console` by default) and, with `EnableTraces=true`, the log group of spans (`/stafeto/spans`), both with a retention in days (14 by default) and both deleted with the stack;
- with `InstanceId` set, an alarm that reboots that instance after five one-minute periods of `StatusCheckFailed_Instance` at 1 or more.

The parameters are `ConsoleLogGroupName`, `RetentionInDays`, `EnableMetrics` (default `true`), `EnableTraces` (default `false`; spans exist only in debug images), `SpansLogGroupName` (not `aws/spans`), `InstanceId` (empty by default) and `PermissionsBoundaryArn` (empty by default; when set, the role carries that managed policy as its permissions boundary, for an operator who may create roles only under a boundary). The outputs are `InstanceProfileName` and `ConsoleLogGroup`.

Deploy it in the Region of the instance, with an identity that may create IAM roles:

```sh
aws --region eu-central-1 cloudformation deploy --stack-name stafeto-cloudwatch \
  --template-file tools/aws/cloudwatch-monitoring.yaml --capabilities CAPABILITY_IAM
```

Launch the image with `--iam-instance-profile Name=<InstanceProfileName>`. The instance needs IMDSv2 (the stafeto images require it) and its default hop limit of 1. The alarm needs the instance ID, so run a second `deploy` after the launch with `--parameter-overrides InstanceId=i-...`, or keep one small stack per instance. `aws cloudformation delete-stack --stack-name stafeto-cloudwatch` removes everything, log groups included.

Lint it with `cfn-lint tools/aws/cloudwatch-monitoring.yaml`; the template passes with no finding.

## The opt-in reporter

The console feed for the reporter includes the kernel log and service
`WRITE` output. Interactive terminal input and `WRITE_SOME` output stay
out of the feed. Only the number of terminal output bytes reaches it.
This selection applies to the mirror; the serial port still carries both.

Build init with `uart-mirror` and the UART driver with `mirror` together.
Init retains the 128 KiB object (256 records) across restarts. Only UART can write it.
At POSIX adoption init maps it read-only into `cwrelay`, checks that
raising access fails and gives the reader no handle. UART keeps 160 KiB
of private timestamp storage for its two byte queues. It publishes original
bytes in output order, omitting inserted CRs and repeated prefixes. A line
longer than 480 bytes occupies multiple records. The last contributing
byte supplies the timestamp. The reader has no effect on UART progress.

The lines the kernel writes on its own port before the driver starts (the
banner, the boot report and the first services: 27 lines on QEMU, about 44 on
EC2) are in the mirror too. The kernel keeps them in a boot log of its own: 128
records of up to 64 bytes, one for the system, appended under the lock of the
port as each write goes out and never changed, so the 64 records of a CPU's ring
cannot overwrite them. The log closes at the first device window over the port,
that is when the driver takes it, and a panic writes nothing to it. A full log
keeps its first records and counts the rest. The first instance of the driver
reads it once with `object_info(LOG)` and `abi::LOG_BOOT`, at most 11 calls of up
to 12 records, before it says a line of its own, and gives the text to the
mirror only, since the port has it. The console prints each line once. A driver
that init starts again reads nothing: the first one gave the lines out, and the
reader sees the restart as `console output interrupted`. It resumes each ring where the last one
stopped, so no line comes twice. The driver says
`uart: boot log N records to the mirror, L lost` once; `L` is 0 for an ordinary
boot. What the kernel itself writes on the port between the death of a driver and
the start of the next is on the port and not in the stream. A machine with no port
(Apple VZ) has an empty boot log, and the kernel's lines wait in the rings for the
driver as before.

`cwrelay` keeps a `trace::mirror::Reader` and polls `Page::mapped()` every
200 ms with an `Anchor` for counter ticks and Unix time. A poll offers up to 256 records
and one restart notice. Track `lost`, `malformed` and `refused` separately.
`Page::terminal()` starts from zero on each writer restart.

Run `cargo xtask uart-mirror base` and `cargo xtask uart-mirror on` for the
two-CPU comparison. Each CPU writes 4,096 kernel records, followed by 256
service writes from the shell. Compare the maximum step and budget overruns
in `docs/contracts.toml`. Growth above 10% needs architectural review.
`cargo xtask uart-mirror break-write` must fail at the mapping check.

`cwrelay` (services/cwrelay) is a small program in the AWS images that reports to CloudWatch. It is in the tree and in the images from release 0.10.0; this section describes the program as the tree has it.

- It is off by default. Init starts the program at each boot (the record `cwrelay` of the table, level 32, 500 us of each 25 ms on CPU 0, 8 MiB of memory) and the program ends at once, with one console line and nothing sent, unless the instance has a role (the instance profile above) and a configuration: `/etc/cwrelay.conf` or a block in the user data that begins with the line `#stafeto-cloudwatch`, with the directives `logs GROUP`, `metrics SECONDS` and `spans GROUP`. An unknown line rejects the whole block, and the console says so. An ended program stays ended until the next boot.
- It gets short-term credentials of the instance role from IMDSv2, keeps them in memory only (no argument, file or log line holds them), signs requests with SigV4 and speaks HTTPS with full certificate checks to three regional endpoints: CloudWatch Logs `PutLogEvents` for the console log (one stream per instance), the OTLP metrics endpoint `monitoring.REGION.amazonaws.com/v1/metrics`, and in debug images the X-Ray OTLP traces endpoint `xray.REGION.amazonaws.com/v1/traces` with the headers `x-aws-log-group` and `x-aws-log-stream`.
- What goes up: the console as log events (the kernel's log and the output of services, in order; what is typed at the terminal and the output of the terminal session stay out, and only their number of bytes goes up as a metric), with `metrics`, the figures of the system and the program's own counters (the table below), each with the instance id in the label `service.instance.id`, so that instances have series of their own; the span batches of `traced` in an image that has it (`relay on` in `/etc/otel.conf`, docs/debugging.md). The console comes from the mirror above: the images for EC2 are built with init's `uart-mirror`, the driver's `mirror` and the reporter's `console-mirror`, which go together; without them the logs hold the program's own lines only. The mirror holds 256 records and the reader starts before it asks for the user data, so the lines of a boot are all in the stream (the boot of an instance prints about 105 records before the program starts; the ring of 64 the first version had lost 41 of them). A burst of more than 256 records between two polls (every 200 ms) loses its oldest lines, and the reader counts them.
- It never blocks the services it reads from: queues have fixed sizes, a full queue drops the oldest data and counts it. Three failures to reach an endpoint in a row open a circuit for 30 s.
- Cost: console lines and counters of one small instance stay well under 1 USD a month at list prices; spans of a debug image cost more with the load. The pricing pages of CloudWatch carry the current Frankfurt rates.

On a real instance: build a private image with `cargo xtask aws image`, deploy the stack, and start it with the role and the block (`cargo xtask aws boot --try --ami AMI --iam-profile INSTANCEPROFILE --user-data FILE`); the instance reaches the endpoints over its public address. `cargo xtask net-cwrelay` runs the program on QEMU against fakes of the metadata service and the three endpoints on the host: off with no block, on with it, the signatures of the three kinds, no secret outside the process, a dead endpoint. It makes no AWS call; the proof on a real instance is separate.

### The metrics

`metrics SECONDS` (10 to 3600; 60 is advised, since CloudWatch bills the OTLP bytes and a shorter period multiplies them) sends one request a period with what follows. Names of the system follow the OpenTelemetry semantic conventions for system metrics, which are in Development: a name may change, and a change is told in the release notes. The resource labels are `service.name` (`stafeto-cwrelay`), `service.instance.id` and `host.id` (the instance id), `cloud.provider` (`aws`) and `cloud.region`.

A counter is a cumulative, monotonic sum with a start time; a sum is cumulative and non-monotonic; a gauge is a value at the time of the report.

| Metric | Unit | Kind | Labels | What it is |
|---|---|---|---|---|
| `system.cpu.time` | `s` | counter | `cpu.mode` = user, system, idle; `cpu.logical_number` | Time of each CPU since it started. |
| `system.memory.usage` | `By` | gauge | `system.memory.state` = used, available | The pool programs get their memory from. |
| `system.process.count` | `{process}` | gauge | `process.state` = running, sleeping, stopped, defunct | POSIX processes. |
| `stafeto.thread.count` | `{thread}` | gauge | none | Threads of those processes. |
| `system.uptime` | `s` | gauge | none | Time since the machine started. |
| `system.network.io` | `By` | counter | `network.interface.name` = eth0; `network.io.direction` = receive, transmit | Bytes of Ethernet frames, without the check sum. |
| `system.network.packet.count` | `{packet}` | counter | `system.device.name` = eth0; `network.io.direction` | Frames. |
| `system.network.packet.dropped` | `{packet}` | counter | `network.interface.name` = eth0; `network.io.direction` | Frames that went nowhere. |
| `system.network.connection.count` | `{connection}` | gauge | `network.transport` = tcp; `network.connection.state` = listen, established, syn_received, close_wait, time_wait | TCP sockets of the network service's own stack in that state, now. |
| `stafeto.network.flow.count` | `{flow}` | gauge | none | TCP flows in the table of the network switch, now. It is 0 while the switch holds none: in a guest where only the service's own stack had connections it stayed 0. |
| `cwrelay.sent`, `.refused`, `.partial` | `{request}` | counter | none | Requests the endpoint took, refused, or took in part. |
| `cwrelay.retries` | `{retry}` | counter | none | Requests sent again. |
| `cwrelay.dropped`, `.console_lost`, `.console_malformed`, `.console_refused` | `{line}` | counter | none | Log lines that were given up. |
| `cwrelay.refreshes` | `{refresh}` | counter | none | Fetches of new credentials. |
| `cwrelay.circuits` | `{opening}` | counter | none | Times the circuit to the endpoint opened. |
| `cwrelay.console_terminal_bytes` | `By` | counter | none | Bytes of terminal output, which the log stream leaves out. |
| `cwrelay.cpu_ms` | `ms` | counter | none | CPU time of the reporter. |
| `cwrelay.log_lines_queued` | `{line}` | gauge | none | Log lines waiting to be sent. |
| `cwrelay.rss_kb` | `KiBy` | gauge | none | Memory charged to the reporter. |
| `stafeto.service.restarts` | `{restart}` | counter | `stafeto.service.name` | Restarts init scheduled for a service since boot, for every service init restarts. |
| `stafeto.service.budget.overruns` | `{overrun}` | counter | `stafeto.service.name` | Overruns of the CPU time budgets of a service since boot, for every service with a budget whose overruns init counts. |
| `system.disk.io` | `By` | counter | `system.device.name` = datadisk; `disk.io.direction` = read, write | Bytes to and from the data volume. |
| `system.disk.operations` | `{operation}` | counter | `system.device.name` = datadisk; `disk.io.direction` | Requests to the disk service that succeeded. |
| `system.filesystem.usage` | `By` | gauge | `system.device.name` = datadisk; `system.filesystem.mountpoint` = /data; `system.filesystem.state` = used, free, reserved | The space of the data volume; the three states add up to its size. |
| `cwrelay.source_errors` | `{error}` | counter | none | Times a source of the figures did not answer. |

The OpenTelemetry semantic conventions have `system.memory.usage`, `system.process.count`, `system.network.connection.count`, `system.filesystem.usage` and the thread count as UpDownCounter (a cumulative sum that is not monotonic). They go as gauges: the CloudWatch endpoint took reports with such sums as partial success and showed no series for them (seen on an instance; the reason it gave was not read).

How to read them:

- **Figures missing.** `cwrelay.partial` above 0 means the endpoint took requests in part and figures (data points or spans) are missing. The reason is on the console, and so in the log stream, in a line `cwrelay: partial success: N rejected: ...`: once for each distinct message, at most 8 of them, 256 bytes of each, with every run that may be an id or a credential struck out as `*`.
- **CPU.** `user` holds the programs and the kernel's work between entries (interrupts, cleanup): the kernel counts sleep and entries from the programs only. Time the hypervisor takes is not seen apart.
- **Memory.** This is the pool that `free` shows. Memory set aside for the system services at boot is outside it, so `used` plus `available` is less than the memory of the instance type.
- **Processes and threads.** POSIX processes only; the set of the system services is fixed. Names, numbers and users of processes are read, added up and dropped on the instance.
- **Network.** Every frame of the wire, the frames of `nginx-fast` among them. A received frame the switch or the stack's lane then drops counts in the bytes; the packets count it as dropped. A frame the device merged or is to cut counts once. Drops the ENA device reports itself are added to `system.network.packet.dropped`. A frame the ENA device took into its queue and dropped afterwards counts both as a packet and as a dropped one. A frame a consumer could not send because no send buffer was free is counted nowhere. Traffic that stays inside the instance (loopback) is not counted. On the Raspberry Pi 5 driver nothing is counted and the three network metrics are absent.
- **Services.** Init writes the two figures to a page `cwrelay` maps read-only; a series is named after the record of init's fixed table, never after a process. A missing series means "not measured", a zero means that nothing happened. A service init gives up on (too many failures in a minute) adds no restart: the console says it. A restart of the network service is never seen here, since `cwrelay` ends with it. The overruns are a lower bound, since the kernel merges notifications; overruns of `cwrelay` and `traced` grow in normal work, so they are no ground for an alarm. The network service's overruns are not counted.
- **Data volume.** The data file service counts what it reads and writes on its disk; cache flushes are not counted, and the root volume and the files in memory are not part of it. The figures come from words the service keeps, so a busy or stuck disk delays no report. `used` can be above the truth: blocks a removal gives back show after the next walk of the volume, which starts when a sixteenth of the volume has been given back and the service is idle. The three states are left out while the service does not know the space: during its first walk, after a clean stop until it has walked again, and on a volume too large for its allocator's window (over 4 GiB). The space is counted at most once a second. An instance with no data volume sends none of the three metrics; a disk with no volume mounted raises `cwrelay.source_errors`. No name of a file or a user leaves the service.
- **Connections.** Each instance of the stack walks its places 64 at a step when STATS is asked, once a second at most. A report holds the counts of the walk that the report before it asked for, so a count is one report old, and a report made before the first walk has ended, the first after a start of the network service, has no connection and flow series. A listening socket counts once, however long its queue is. A loopback connection counts both its ends. Sockets of a program with a stack of its own (`nginx-fast`) are absent; the flows of the switch hold them. No address and no port leaves the service.
- **Size.** The counts of connections and flows add 6 series to a report. In the test of the encoder with 2 CPUs a report grows from 2537 to 3086 bytes: about 550 bytes a minute more at `metrics 60`. The figures of the services add up to two series a service: in the encoder's test, 3 services add 4 series and 346 bytes to the report of 2 CPUs. The data volume adds 7 series and 879 bytes: at `metrics 60` about 38 MB a month for each instance, about $0.019 at $0.50 a GB of OTLP ingestion (CloudWatch pricing page, read 25 December 2026). A whole report of a `t4g.small` (2 CPUs, a data volume) was 5003 bytes: at `metrics 60` about 220 MB a month for each instance, about $0.11 at $0.50 a GB, the price of OTLP metric ingestion in eu-central-1 (usage type `EUC1-CW:OTEL:Bytes` in the AWS Price List API, read 26 December 2026). CPUs and services add to the size, and console lines in CloudWatch Logs are billed apart.
- **Reading by PromQL.** The query API of the metrics endpoint refuses a selector with no exact metric name, a match on `__name__` by a regular expression included: ask for each metric by its name, as in `{"__name__"="system.disk.io","@resource.service.instance.id"="INSTANCE"}`. Queries in the CloudWatch console are free; queries through the API are billed by the samples they read.
- **Who else reads it.** Any program with a session of the network service may ask it for STATS and reads the traffic of the whole machine. The session of the VPN tunnel is refused. The same holds for the data file service and the counts of the whole volume.
- **Later versions.** The network service may refuse STATS with NOT_ALLOWED and the data file service with PERMISSION, or either may bring the figures up to date less often; the reporter then goes on without those series. The kernel's CPU call may give the CPU times in steps of up to 1 ms.
- **A source that does not answer** leaves its metrics out of that report and raises `cwrelay.source_errors`; an old value is never sent as a new one. A report that does not reach CloudWatch is not kept: the counters are cumulative and the next report holds the total. The network service is the one the reporter also sends through: a process that has lost it ends, the reporter too, until the next boot.

`src/system.rs` of the reporter collects the figures (the kernel's CPU call, the list of the process service, STATS of the network service) and `lib/otlp-metrics` encodes them; `cargo xtask net-cwrelay` checks them against the fake endpoint.

Reports go up while programs keep every CPU busy. `cwrelay` runs at level 32, above every program, under a budget of 500 us of each 25 ms on CPU 0: it takes 2 % of that CPU at most, and only while it has something to send (the run on a t4g.small took 0.015 %). Once the budget is spent it runs only when nothing else does, so a report that does not fit goes on in the next period.

What this means for real time: the reporter delays nothing above level 33, so no driver and no service above 33, and no real-time thread above 45 on CPUs 2 and 3. At 33 (the loop of the layer service) it can delay only while it holds a lock of the layer, within its portion. A program's thread on CPU 0, a SCHED_FIFO one started from the shell as well, may wait for it for 1 ms at most. The helper threads that resolve names are ordinary threads (SCHED_OTHER), so a busy thread of SCHED_FIFO or SCHED_RR, of any priority, on the CPU they need stops name resolution: reports go on over a connection that is already open, and a new connection waits until that thread gives up the CPU. The levels are on [the levels page](levels.md).

## The debug image with spans

`cargo xtask aws image --otel` builds the ordinary image with four additions: the kernel with its time stamps (feature `stamps`), the exporter `traced` with its record in init's table, what serves it (init's feature `aws-otel`, the serials of the process service, the live marks of the network service) and `/etc/otel.conf` with `relay on` and `sample 500`. The option takes `--session` alone. The image is private and registered as `stafeto-debug-otel-SESSION`; its init carries the mark `stafeto-debug-otel`, and `cargo xtask aws release` refuses a disk that holds it. The image is for a machine of two CPUs (t4g.small): `traced` runs on CPU 1 under 100 us of each 10 ms, since the budgets of the ordinary table take all of CPU 0 that init allows. Its table has 18 records, one above the limit of the other images.

```sh
cargo xtask aws image --otel --session otel1
aws --region eu-central-1 cloudformation deploy --stack-name stafeto-cloudwatch \
  --template-file tools/aws/cloudwatch-monitoring.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides EnableTraces=true
printf '#stafeto-cloudwatch\nlogs /stafeto/console\nmetrics 60\nspans /stafeto/spans\n' > otel-user-data
cargo xtask aws boot --session otel1 --ami "$(cat target/aws/otel1/ami-debug-otel.txt)" --try \
  --iam-profile INSTANCEPROFILE --user-data otel-user-data
```

The spans arrive in the log group of spans with no setup of the account, and Logs Insights reads them there (`filter traceId = "..."`). The trace view of the console needs the spans indexed: Transaction Search, or an X-Ray resource policy for this log group ([sending spans to your own log group](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Transaction-Search-custom-log-group.html)); both are settings of the account. One IPC call in 500 is kept: a loaded system on QEMU made about 1,000 calls a second, which gives about 240 spans a minute, and an idle one gives fewer (not measured on an instance; a burst of traffic gives more) (docs/debugging.md, "Live OpenTelemetry export"). Each trace is one call: the span `ipc.call` with its child `ipc.serve`, the names of the two programs, their thread numbers and process serials. The kernel's stamps carry no link between one call and the next, so the calls one web request makes are separate traces, close together in time. The third span `netd.request` needs a machine of one CPU and is absent here.

The design and the open points are tracked in issue #1012.
