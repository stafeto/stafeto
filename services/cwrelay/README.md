# CloudWatch relay core (#1012)

This library has no startup record. Images leave it off. Its caller owns a
zero-initialized `struct relay` and `struct logs`, initializes libcurl, loads
the configuration and calls `shutdown_relay` before libcurl cleanup. All
calls run serially. `prepare` returns `SENT` for a usable role, `NO_ROLE`
when the role path returns 404, and `RETRY` for a temporary failure.

`enqueue` takes one complete UTF-8 line with a Unix millisecond timestamp.
The 256 KiB queue holds 512 lines of at most 502 bytes. Overlong and
malformed lines count as drops. `flush_logs` keeps up to 64 KiB of encoded
JSON stable through retries. Its deadline limits when attempts may start.
Individual synchronous transfers may finish later. The caller must keep
console polling separate from blocking transfers.

`deliver` accepts one metrics or spans body up to 64 KiB. The producer
retains retry ownership. The future init-granted channel must copy a stable
batch before calling this function. There is no loopback listener.

Run `python3 services/cwrelay/test.py` with a C compiler, libcurl with AWS
SigV4 support and OpenSSL with `req -addext` on PATH. The host test uses
local HTTP and TLS servers, a temporary trust bundle and synthetic records.
Only test builds redirect connections. The server checks the signature
against the bytes received and checks that changing a byte fails.
The wrong-host certificate is trusted by the test bundle. The final request
must reach certificate verification and fail there.

Pending: guest startup and resource limits, measured CPU and peak memory,
boot retry scheduling, relay health export, UART input and the traced channel.
Host results cover the transport and queue only.
