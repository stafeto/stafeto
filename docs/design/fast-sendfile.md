# Prototype: sending a cached file on a fast socket

`STAFETO_FAST_SENDFILE=1` is an experimental build for measurement.
The tests below cover reader lifetimes and end-to-end cleanup. They do
not yet exercise clone, ACK and reset permutations inside F-Stack or
inject allocation and send failures on both sides of mbuf attachment.
Those tests remain open before production use.

Proposed opt-in path for plain HTTP on nginx-fast. The normal build keeps
`sendfile off`. The fast build needs F-Stack's `FF_ZC_SEND` and a chain
writer able to send the memory headers before a file range. TLS, filters
that need the body in memory, ordinary sockets and uncached files retain
their buffered path.

## One owner for each reference

1. Resolve the input descriptor with the same access and range checks as
   `pread`. Under the cache lock acquire a reader on a ready entry. Refuse
   a saturated count. For a [data volume](../data.md) recheck the session,
   live channel and generation around acquisition. Use only a range inside
   the recorded length, with checked offset arithmetic. Release the lock
   before entering the stack.
2. Freeze the selection for this response. Its request cleanup owns one
   reader through all partial writes and `EAGAIN` retries. Advance the
   nginx chain only by bytes accepted. A later write, truncate, unlink or
   service restart can invalidate lookup for the next response. Eviction
   and refills must leave the old pages alone until their last reader goes.
   After progress, terminate a failed response if its snapshot cannot be
   kept. Reopening the file could splice two generations.
3. Each submitted external buffer owns an additional reader. Build a
   read-only mbuf over exactly its byte range. A failure before attachment
   returns the reader directly. After attachment the external storage
   destructor alone returns it. TCP may split or clone the mbuf, transmit
   it repeatedly, and retain it past the last HTTP write. ACK, abort and
   reset all drop storage through the same last-reference callback. The
   callback performs only bounded atomic accounting, with no IPC, heap
   allocation or cache lock. The stack owns a submitted chain even when
   its send fails. Socket close alone is insufficient evidence of release.

## Device boundary

The cache belongs to the worker. The F-Stack interface still copies the
packet into its own TX cells. Only those cells enter the existing netd
path. The switch checks a private copy of the headers and keeps the cells
until device completion. Neither netd nor the device gets a cache handle,
page address, adjacent bytes or access to another process. This removes
the nginx read buffer and TCP payload copy on eligible sends. It requires
no new kernel authority. Direct device access to cache objects is outside
this design.

## Acceptance

Hold an old generation across eviction pressure and a write, check a new
reader sees the new generation, and vary ACK, last-clone and reset order.
Exercise partial writes and injected failures before and after attachment.
Verify byte equality and zero final pins on QEMU, including a reset while
TCP still owns data. A copy fallback alone cannot satisfy the test: require
positive external attachment and release counts. Compare CPU and rate only
in matched hardware runs with the same sendfile setting on both servers.

## Prototype

`STAFETO_FAST_SENDFILE=1 cargo xtask net-try sendfile` selects a local
QEMU image with a data volume. The static module presents the pinned file
as a read-only nginx memory buffer. This keeps the existing chain writer
and its partial-write accounting. The fast `writev` glue recognizes a
pinned range with an optional header and builds an external mbuf. The
header is copied. Larger vectors than the configured 16 KiB send space,
busy cache lookups, ENOBUFS and socket backpressure use the ordinary vector path.
The switch and the default build have no new device mapping.

The probe rate-limits `/pin.bin`, updates its final byte after the first
KiB, checks both responses and closes another connection with zero linger.
`STAFETO_LAYER_EXTRA_FEATURES=break-sendfile-copy` forces copied vectors;
`break-sendfile-pin` skips release. The probe requires external references
and zero outstanding pins within two seconds of starting the third client.
The 64 KiB response at 8 KiB/s needs several more seconds to finish.
`STAFETO_BREAK_SENDFILE_NATURAL=1` drains it normally, so the deadline
must reject even a zero-pin sample. Host controls `break-sendfile-early`,
`break-sendfile-leak` and `break-sendfile-wrap` exercise `posix-map`.
