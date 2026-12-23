/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#ifndef CWRELAY_H
#define CWRELAY_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <curl/curl.h>

enum signal_kind { CREATE_STREAM, LOGS, METRICS, SPANS };
enum outcome { SENT, REFUSED, RETRY, NO_ROLE };
enum { BODY_MAX = 16384, OTLP_MAX = 65536, GROUP_MAX = 512 };

struct config {
    char logs[GROUP_MAX + 1], spans[GROUP_MAX + 1];
    unsigned metrics;
};

struct credentials {
    char id[129], secret[257], token[8193];
    time_t expires;
};

struct relay {
    struct config config;
    struct credentials role;
    char region[64], instance[32], token[2049];
    /* When to renew the metadata token, when to ask again for the role, when to send again. */
    time_t renew, ask, circuit;
    CURL *metadata, *upstream[3];
    char body[BODY_MAX + 1];
    size_t used;
    uint64_t refreshes, circuits, sent, refused, partial, retries, dropped;
    unsigned failed;
    long retry_after;
    CURLcode transport_error;
};

/* Zero on success, otherwise the first bad line. Failure leaves all signals off. */
unsigned configure(struct config *, const char *, size_t, int user_data);
enum outcome load_config(struct relay *, time_t, int stamps, unsigned *bad_line);
int credentials(struct credentials *, char *);
int valid_region(const char *);
enum outcome prepare(struct relay *, time_t);
enum outcome deliver(struct relay *, enum signal_kind, const void *, size_t, time_t);
void shutdown_relay(struct relay *);

enum { LOG_SLOTS = 512, LOG_LINE = 502 };
struct line {
    uint64_t ms;
    uint16_t len;
    char data[LOG_LINE];
};
struct logs {
    struct line queue[LOG_SLOTS];
    size_t start, count, pending, bytes;
    unsigned attempts;
    int created;
    time_t due, deadline;
    char batch[OTLP_MAX];
};

/* The OTLP body of the relay's own counters as gauges (ExportMetricsServiceRequest), at most
 * `cap` bytes; 0 when it does not fit. `queued` is the lines waiting, `rss_kb` the memory and
 * `cpu_ms` the CPU time of the process. */
size_t encode_metrics(uint8_t *out, size_t cap, const struct relay *, uint64_t queued,
                      uint64_t rss_kb, uint64_t cpu_ms, const uint64_t console[4], uint64_t now_ns);
/* `console` is the lines lost, malformed and refused by the reader of the console mirror and the
 * bytes the terminal wrote that the feed leaves out. */

void enqueue(struct relay *, struct logs *, uint64_t, const char *, size_t);
void flush_logs(struct relay *, struct logs *, time_t, unsigned jitter);

#endif
