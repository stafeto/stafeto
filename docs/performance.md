# HTTP on one vCPU

On a 5,349-byte file, nginx-fast with three opt-in ENA settings exceeded the Linux ceiling in one paired run. Linux had lower tail latency in the spread-load tests. These measurements cover one worker serving `/mime.types` from the image layer without a datafs call. They give no general ranking for other sizes, storage paths or machines.

The source is the December 18-20 measurement report `2026-12-18-parity-step1.md`. The section labels below identify the experiments. The setup in Step 1 and Step 7 used c6g.medium, one vCPU, MTU 9001 and 64 connections. The client measured both servers in the same session. The ceiling measures throughput under saturation. The latency tests scheduled requests at a fixed rate. CPU time is in microseconds per response.

## Network baseline

EC2 gives an instance type a baseline bandwidth and lets it send and receive more for a time on network credits. Above the baseline it may queue or drop packets, and the ENA statistics count that (`bw_in_allowance_exceeded`, `bw_out_allowance_exceeded`). The baseline of c6g.medium, the type of every figure in the tables of this page, is 0.5 Gbit/s, for the client and for both servers. A 5,349-byte answer takes about 5.6 KB on the wire, so the 36,700 requests a second of the half-load runs are about 1.7 Gbit/s and ceilings of 74,000 to 97,000 requests a second are about 3.3 to 4.3 Gbit/s, from 3 to 9 times the baseline. stafeto and Linux ran under this same condition, on one instance type, with one client, in the same sessions.

The client's inbound counter was read around each half-load round. It was the only allowance counter of the client that rose.

- The half-load table below (December 20, 16 rounds: four a system for each of the two worker policies): with the default policy it rose in 3 of 4 stafeto rounds and 1 of 4 Linux rounds, and with grouped sending in 1 of 4 rounds of each system, by 2 to 5 events a round.
- The sendfile sessions of December 19: 3 of 6 stafeto rounds and 2 of 6 Linux rounds.
- The half-load rounds of the two sessions behind the 80,861 and 89,295 ceilings: both stafeto rounds and one of the two Linux rounds.

The counters of the Linux server's interface stayed at zero in these sessions, save 8 outbound events in one round of December 20. The last reading of the stafeto server's console in each session was zero. No counter was read around any closed-loop ceiling run, so none of the ceiling figures on this page has one.

Lost answers at a larger type (December 26): on c6g.xlarge, nginx-fast at 200,000 requests a second with a 4.4 KB page sends about 7.5 Gbit/s, above the network baseline of the instance (1.25 Gbit/s). In 15 boots at this load, between 0 and 97 answers in a million per boot took longer than 100 ms; the 189 whose times were recorded took 240 to 250 ms, which fits a lost segment that is sent again by timer. At the same request rate with a 100-byte page (0.64 Gbit/s), none of 36 million answers took longer than 100 ms. The cause of the losses is not known ([#1473](https://github.com/stafeto/stafeto/issues/1473)).

## Ceiling

Step 6a, end-of-round wake, December 19:

| nginx-fast settings | Requests/s | CPU us/response |
| --- | ---: | ---: |
| Default, three options off | 80,861 | 12.3 |
| LLQ, zero-copy transmit and device checksums | 89,295 | 11.1 |

The Linux ceiling in the enabled run was 85,709 requests/s. The ratio was 1.04. The switch still recorded 157 budget overruns in that session.

Step 7, sendfile, December 19: experimental `STAFETO_FAST_SENDFILE=1` with `--zc-pad` and the three ENA options reached a median of 95,001 requests/s at 10.2 us per response across three runs. Linux with sendfile enabled in those sessions served 74,070 to 76,617 requests/s. The faster Linux range of about 86,000 to 88,000 with sendfile disabled came from earlier Step 6b sessions with a different kernel. Comparing 95,001 to that range crosses sessions. The 200,116-byte certificate file rarely used the external buffer path in Step 7. The paired 1, 10 and 256 KiB cases requested in #761 remain unmeasured in this report.

## Half-load latency

<!-- claim:network-tail -->

The December 20 section on the load generator and polling period traces the earlier bursts on both systems to the 10 ms timers in `h2load`. `--stagger` spreads the connection starts. Raw latency runs from the actual send to the response. A measurement from the scheduled start would also include generator delay.

The December 20 section on sending answers in groups reports the following medians over four 30-second rounds per setting at 36,700 requests/s. Both settings used LLQ, zero-copy transmit and device checksums. Each Linux column comes from the sessions for that row. Latencies are in microseconds.

| Worker policy | stafeto p99 | Linux p99 | stafeto p99.9 | Linux p99.9 | stafeto CPU us/response | stafeto ceiling/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | 590 | 496 | 818 | 688 | 15.0 | 88,591 |
| Flush every four answers | 495 | 469 | 668 | 628 | 15.8 | 87,388 |

Publishing TX every four answers cost another 0.8 us of CPU per response and reduced the ceiling by 1.4%. Both high percentiles still exceeded Linux's. Maximum delays around 5 ms coincided with gaps in the client's sends. The client waits for replies before reusing a connection, so the timing alone cannot identify which side stalled first. Flushing did not eliminate these delays.

## Repeating the comparison

Follow the [bench setup, cost and cleanup procedure](aws-bench.md). The commands below use a private measurement image. The runs incur charges. Set `IMAGE` to the image returned by the build.

```sh
cargo xtask aws image --cost --llq --zc --txsum
cargo xtask aws bench --stafeto-ami "$IMAGE" --type c6g.medium \
  --connections 64 --stafeto-port 8080 --linux-mtu 9001 \
  --path /mime.types --stagger --rounds 2 \
  --stafeto-prep-file tools/aws/prep-fast-layer-1w-nostats.sh
```

Build with `--cost` alone for the default ENA comparison. For the grouped row add `--fast-flush 4` to the three-option build. This sets `STAFETO_FAST_FLUSH_EVERY=4`. The separate `STAFETO_FAST_ROUND_US` control and grouped flushing are both off by default. Repeat the paired sessions in reverse order and keep profiling separate.

The historical grouped runs pinned `RATE=36700` in a local client template. Check the generated rate before comparing results. Step 7 also changed the Linux sendfile setting locally. The commands reproduce the setup; exact comparisons require the same client changes. Record the server settings, client send gaps and actual rate with each result.
