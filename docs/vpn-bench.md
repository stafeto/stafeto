# WireGuard on one vCPU

The VPN image of stafeto carried one TCP stream at 560 Mbit/s in both directions on an AWS c6g.medium, which was the rate the sender was capped at. These are the figures of one session on 26 December 2026. Linux is faster: in another series of the same day it carried 37 % more on the same instance type (the section below).

## Beside Linux

By the medians of 4 boots of each system on a c6g.medium, Linux carried 37 % more: 1470 against 1073 Mbit/s up and 1473 against 1079 Mbit/s down, one TCP stream of 5 s in each direction in each boot, with a c6g.xlarge as the other end. The details and limits are in [the notes of 0.11.0](releases/0.11.0.md#the-vpn-tunnel-beside-linux). The figures of the sections below are from the earlier session, with a send ring of 64 frames in the tunnel service (256 since).

## Setup

- Server: c6g.medium (Graviton2, 1 vCPU) in eu-central-1, running the VPN image built from commit `c2121b434` with timing output added to the tunnel service for this run. Nothing else ran on the server.
- Peer and sink: one c6g.large with Amazon Linux 2023 and the WireGuard of its kernel. The tunnel interface lived in a network namespace, and `iperf3` listened outside it on the public address of the instance. A packet therefore went from the peer through the tunnel to the server, which translated its address and sent it back to the same machine.
- The peer reached the server over the private subnet. MTU of the tunnel: 1,420 bytes.
- c6g.medium has a baseline bandwidth of 0.5 Gbit/s and bursts up to 10 Gbit/s. Every run here was 10 s long or shorter and fell within that burst.

"Upload" is from the peer through the server to the sink, and "download" is the reverse.

## Throughput

One TCP stream, three runs of 10 s in each direction, the sender capped with `iperf3 -b 560M`:

| Direction | Run 1 | Run 2 | Run 3 | Retransmits | Busiest CPU of the peer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 560 Mbit/s | 560 Mbit/s | 560 Mbit/s | 0 | 22% |
| Download | 560 Mbit/s | 560 Mbit/s | 560 Mbit/s | 0 | 24% |

Without the cap, one run of 6 s in each direction:

| Direction | Throughput | Retransmits | Busiest CPU of the peer |
| --- | ---: | ---: | ---: |
| Upload | 948 Mbit/s | 4,971 | 41% |
| Download | 898 Mbit/s | 3,269 | 38% |

These two are single runs. They show what one session saw and support no claim about a sustained rate.

## UDP

One run for each row, at a fixed offered rate. The rates count UDP payload.

| Payload (packet in the tunnel) | Offered | Time | Loss, upload | Loss, download | Busiest CPU of the peer |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1,392 B (1,420 B) | 520 Mbit/s | 3 s | 0.027% | 0% | 48% |
| 36 B (64 B), about 139,000 packets/s | 40 Mbit/s | 5 s | 0.061% | 0.005% | 84% |

With 100 Mbit/s of 36-byte payload offered for 4 s in the upload direction, one CPU of the peer was at 99% and the peer sent 74 Mbit/s of it. That run measures the peer, so it gives no figure for the server.

## Time to encrypt and decrypt

The tunnel service timed one transport message at its start and printed the shortest of its tries:

| Packet inside | Encrypt | Decrypt |
| --- | ---: | ---: |
| 1,420 B | 4.5 us | 4.5 us |
| 64 B | 0.69 us | 0.72 us |
