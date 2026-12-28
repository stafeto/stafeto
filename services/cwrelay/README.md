# CloudWatch reporter (#1012)

`cwrelay` is a program of the images for EC2 that reports to CloudWatch. It is off unless the
instance opts in. This directory holds the C core (libcurl with SigV4 over verified TLS), the
main loop of the program (`main.c`), and the Rust part that runs it on stafeto (`src/main.rs`,
`build.rs`).

## Start

Init has a record `cwrelay` in the tables of the images for EC2 and starts the program at each
boot. The program fetches the user data of the instance through IMDSv2 (or reads
`/etc/cwrelay.conf` when that file exists) and ends at once, with one console line, unless it
finds the block `#stafeto-cloudwatch` with at least one of `logs GROUP`, `metrics SECONDS` and
`spans GROUP` and the instance has a role:

```text
cwrelay: no opt-in block, off            the user data has no block (or none at all)
cwrelay: the opt-in block has a line it does not know, off
cwrelay: no metadata service, off        no answer in about two minutes (not an EC2 instance)
cwrelay: the instance has no role, off
cwrelay: on, logs yes, metrics every 10 s, spans yes
```

An unknown line rejects the whole block. The record is `Restart::Never`: an ended program
stays ended until the next boot. Its main thread stands at level 32, above the ordinary
programs, under a budget of 500 us of each 25 ms that drops it to level 1 once spent; its helper
threads are ordinary ones (`docs/levels.md`). The memory quota is 8 MiB. Budget and quota are provisional (decision 0091) until the
handshake CPU, full and resumed, and the peak memory are measured on AWS.

## What it sends

- Logs: the console, read from the mirror that init maps read-only (feature `console-mirror`, with
  init's `uart-mirror` and the driver's `mirror`): the kernel's log and the output of services in
  order, every 200 ms. The output of the terminal session is not in the mirror; its bytes are
  counted and the count goes up as a metric. A burst that wraps the 256 records loses the oldest; the reader starts before the user data is fetched, so the lines of the boot are kept (queued, up to 512, and dropped when the program turns out to be off);
  the reader counts them (`cwrelay.console_lost`). Without the feature the logs hold the
  program's own lines. Stream named by the instance id, `CreateLogStream` and `PutLogEvents` in
  batches under the 1 MiB rule.
- Metrics: every `metrics` seconds one OTLP request with the figures of the system (CPU time,
  memory, processes, threads, uptime, the traffic of the wire; the table is in
  `docs/aws-monitoring.md`) and its own figures (`cwrelay.*`, counters but two gauges), with the instance id as
  `service.instance.id` and `host.id`. `src/system.rs` collects, `lib/otlp-metrics` encodes. Two
  console lines follow: `cwrelay: metrics ...` (size, time to collect, processes, sources that
  did not answer) and `cwrelay: stat ...`.
- Spans: the batches `traced` hands it (`proto_init::relay`): init gives both programs one
  channel and one 64 KiB buffer, mapped for writing in `traced` and read-only here. `traced`
  puts a batch in the buffer and calls the channel with the batch number and its length; the
  relay sends the batch to the X-Ray endpoint with the headers `x-aws-log-group` and
  `x-aws-log-stream` and answers with the number and the outcome (sent, refused for good, may be
  repeated). A request of another size, a batch past the buffer or an empty one is refused. The
  relay keeps no queue of spans: the retries belong to `traced`. When the relay ends, the channel
  closes and `traced` sees it.

The credentials of the role live in the memory of the program: never in an argument, a file or a
log line. A dead endpoint (three failures to talk to it in a row) opens a circuit for 30 s; a 403
drops the credentials and opens the circuit for 5 minutes after the second one.
The CA bundle is read once, at the start, into one trust store that every TLS context shares; a
store that cannot be built is said on the console and nothing is sent. The reading is work of the
processor on 2 % of one CPU, so the first report comes that much later: a second or two on a t4g by
estimate, 20 to 40 s on an emulated CPU. A request over TLS has 4 s to connect and 6 s in total,
the first one with each endpoint 25 s and 30 s.
The credentials are asked for again 15 minutes before their end. While the metadata service still
gives out the old ones, they stay in use, and the next ask comes a minute later.

## Tests

- `python3 services/cwrelay/test.py`: the core against local servers (host, needs libcurl with
  SigV4 built on OpenSSL; `CURL_CONFIG` names its `curl-config` and `OPENSSL_DIR` the OpenSSL, when
  those of the system will not do).
- `cargo test -p traced`, `cargo test -p init`: the wire of `traced` to the relay, the table.
- `cargo xtask net-cwrelay`: two boots on QEMU with a fake metadata service and fake
  endpoints on the host (`tools/cwrelay_fake.py`): off by default; on with the block, the three
  kinds arrive signed, no secret leaves the process, a dead endpoint opens the circuit without
  growth of memory. The program of that image is built with the feature `test-routes`, which
  sends the HTTPS requests to the fake's address; no other image has the feature.

Pending: measured CPU and memory on AWS.
