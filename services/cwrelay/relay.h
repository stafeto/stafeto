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
    /* One handle for the three endpoints: curl parses the CA bundle once for a handle. */
    CURL *metadata, *upstream;
    /* The endpoints that have answered or been waited for: their limits are the short ones. */
    unsigned char settled[3];
    /* The CA bundle, read once; every TLS context of curl takes a reference of its own. */
    struct x509_store_st *anchors;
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
/* Builds the trust store when there is none yet; 0 when it cannot be built. */
int relay_trust(struct relay *);
void relay_say(const char *line);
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

void enqueue(struct relay *, struct logs *, uint64_t, const char *, size_t);
void flush_logs(struct relay *, struct logs *, time_t, unsigned jitter);

#endif
