# OTLP trace requests (#952)

`otlp::encode` writes an `ExportTraceServiceRequest` for one service instance and one instrumentation scope. Give it Unix nanoseconds, nonzero IDs, redacted attributes and a mutable byte slice. Send only the returned prefix. Discard partial output on error; on `BatchFull` split the batch before retrying.

The encoder uses no heap allocation per span. It caps output at 64 KiB, input at 128 spans, attributes at eight per span and eight extra per resource, and each string at 256 UTF-8 bytes. The deepest chain is request, resource spans, scope spans, span, attribute and value. Each enclosing length can move its payload once. There is no recursion over user data. Use unique attribute keys; the encoder supplies `service.name`.

`spans::build` takes a merged window, clock anchor, capture ID and limits on records, slices and active operations. It assigns IDs by input position, pairs service and program boundaries and marks incomplete slices with `unmatched=1`. An enclosing epoll wait can parent a socket call. Cross-source joins require caller-supplied thread bindings, a unique enclosing call with the same method, and matching request and reply wake causes. The console labels identify processes, so the file exporter leaves those bindings empty.

`sender::Sender` queues up to eight requests, including one in flight. Poll with nondecreasing Unix milliseconds, then supply complete headers or report transport failure. The caller handles deadlines, partial writes, response bodies and loss accounting. A full queue returns `Full`. Retryable responses and transport failures use jitter, a three-attempt limit and a 30-second lifetime. `Retry-After` accepts seconds or an IMF-fixdate.

Live reading, time mapping, sampling, redaction, events and links, TLS transport and partial-success handling remain separate work. See [the tracing design](../../docs/design/tracing.md).
