# OTLP trace requests (#952)

`otlp::encode` writes an `ExportTraceServiceRequest` for one service instance and one instrumentation scope. Give it Unix nanoseconds, nonzero IDs, redacted attributes and a mutable byte slice. Send only the returned prefix. Discard partial output on error; on `BatchFull` split the batch before retrying.

The encoder uses no heap allocation per span. It caps output at 64 KiB, input at 128 spans, attributes at eight per span and eight extra per resource, and each string at 256 UTF-8 bytes. The deepest chain is request, resource spans, scope spans, span, attribute and value. Each enclosing length can move its payload once. There is no recursion over user data. Use unique attribute keys; the encoder supplies `service.name`.

The wire encoder and host tests are complete. Live reading, time mapping, sampling, redaction, events and links, HTTP transport and collector response handling remain separate work. See [the tracing design](../../docs/design/tracing.md).
