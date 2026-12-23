# smoltcp 0.14.0, patched

This is smoltcp 0.14.0 from crates.io (licence: 0BSD, see LICENSE-0BSD.txt) with five changes.

1. In `src/iface/interface/mod.rs`, `InterfaceInner::lookup_hardware_addr`: a destination that is
   an address of the interface itself resolves to the interface's own hardware address, with no
   neighbour cache lookup and no ARP request. The loopback of netd (127.0.0.1 is the second address
   of the Ethernet interface) used to depend on seeded ARP entries, and a destination with no entry
   took the interface-wide ARP slot (one request a second) and stalled it.

2. In `src/iface/interface/ipv4.rs`, `InterfaceInner::process_ipv4`, with `fill_if_vacant` in
   `src/iface/neighbor.rs`: a unicast IPv4 packet whose source is on the link of the interface
   (other than its own addresses and loopback) teaches the neighbour cache the source's hardware
   address before the packet is processed, only when the cache has no live entry for that address
   and has a free slot. It never overwrites a live entry and never evicts one, so a spoofed packet
   cannot replace the gateway's entry and sources on the link cannot push it out of the cache.
   Upstream only renews an entry that exists. The reset to a SYN for a port with no listener is sent
   once, and with no entry the stack dropped it (and sent an ARP request, one a second for the
   whole interface), so the peer saw the reset only after its own SYN retransmission a second later
   (stafeto-design#730). The tests are in `tests/neighbour-learn` (`cargo test -p neighbour-learn`).

3. In `src/socket/tcp.rs`, `Socket::remote_window` and `Socket::send_unacked`: read-only accessors
   of the window the peer announced and of the oldest unacknowledged sequence number, for the dump
   of the send queues that netd prints in a build with its feature `probe-dump`.

4. In `src/socket/udp.rs`, `Socket::send_pending` (whether a datagram, one of no octets included,
   still waits in the transmit buffer) and `Socket::mute` (the socket takes no datagram from then
   on). netd keeps the muted socket of a closed description until its buffer is empty, and its port
   is free for a new socket meanwhile (`services/netd/src/drain.rs`).

5. In `src/storage/packet_buffer.rs` and `src/socket/udp.rs`, `has_room`: whether a datagram of a
   length goes into a buffer now. netd reports a datagram socket writable only when the longest one
   goes (the tests are in `services/netd/src/datagram.rs`).

The manifest leaves out the examples, tests, benches and dev-dependencies; `src/`, `build.rs` and the
licence are unchanged otherwise. Remove this directory and the `[patch.crates-io]` entry of the
workspace manifest when smoltcp has all five changes.
