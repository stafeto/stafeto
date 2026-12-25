# HTTP on one vCPU

On a 5,349-byte file, nginx-fast with three opt-in ENA settings exceeded the Linux ceiling in one paired run. Linux had lower tail latency in the spread-load tests. These measurements cover one worker serving `/mime.types` from the image layer without a datafs call. They give no general ranking for other sizes, storage paths or machines.

The source is the December 18-20 measurement report `2026-12-18-parity-step1.md`. The section labels below identify the experiments. The setup in Step 1 and Step 7 used c6g.medium, one vCPU, MTU 9001 and 64 connections. The client measured both servers in the same session. The ceiling measures throughput under saturation. The latency tests scheduled requests at a fixed rate. CPU time is in microseconds per response.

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
