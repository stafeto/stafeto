/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include "relay.h"
#include <stdio.h>
#include <string.h>

_Static_assert(LOG_SLOTS * sizeof(struct line) == 256 * 1024, "console queue quota");
_Static_assert(LOG_SLOTS < 10000 && OTLP_MAX + LOG_SLOTS * 26 < 1048576, "PutLogEvents limits");

static int utf8(const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        unsigned c = s[i++];
        if (c < 128)
            continue;
        if (c < 194 || c > 244)
            return 0;
        unsigned more = c < 224 ? 1 : c < 240 ? 2 : 3;
        if (n - i < more || (c == 224 && s[i] < 160) || (c == 237 && s[i] >= 160) ||
            (c == 240 && s[i] < 144) || (c == 244 && s[i] >= 144))
            return 0;
        while (more--)
            if ((s[i++] & 192) != 128)
                return 0;
    }
    return 1;
}

void enqueue(struct relay *r, struct logs *q, uint64_t ms, const char *data, size_t n)
{
    if (!n || n > LOG_LINE || !utf8((const unsigned char *)data, n)) {
        r->dropped++;
        return;
    }
    if (q->count == LOG_SLOTS) {
        q->start = (q->start + 1) % LOG_SLOTS;
        q->count--;
        r->dropped++;
    }
    struct line *line = &q->queue[(q->start + q->count++) % LOG_SLOTS];
    line->ms = ms;
    line->len = (uint16_t)n;
    memcpy(line->data, data, n);
}

static size_t escape(char *out, const struct line *line)
{
    static const char hex[] = "0123456789abcdef";
    size_t n = 0;
    for (size_t i = 0; i < line->len; i++) {
        unsigned char c = line->data[i];
        if (c < 32) {
            memcpy(out + n, "\\u00", 4);
            n += 4;
            out[n++] = hex[c >> 4];
            out[n++] = hex[c & 15];
        } else {
            if (c == '"' || c == '\\')
                out[n++] = '\\';
            out[n++] = (char)c;
        }
    }
    return n;
}

/* A clock step backwards starts a separate batch. Retried bytes live
 * independently of the queue so new console lines can keep arriving. */
static void batch(struct relay *r, struct logs *q, time_t now)
{
    size_t at = snprintf(q->batch, sizeof q->batch,
        "{\"logGroupName\":\"%s\",\"logStreamName\":\"%s\",\"logEvents\":[",
        r->config.logs, r->instance);
    uint64_t first = 0, last = 0, ms = (uint64_t)now * 1000;
    while (q->count) {
        struct line *line = &q->queue[q->start];
        if (line->ms < ms - 14 * 86400000ULL || line->ms > ms + 7200000) {
            r->dropped++;
        } else {
            if (q->pending && (line->ms < last || line->ms - first > 86400000))
                break;
            if (at + 80 + 6 * line->len >= sizeof q->batch)
                break;
            if (!q->pending)
                first = line->ms;
            last = line->ms;
            at += snprintf(q->batch + at, sizeof q->batch - at, "%s{\"timestamp\":%llu,\"message\":\"",
                           q->pending ? "," : "", (unsigned long long)last);
            at += escape(q->batch + at, line);
            memcpy(q->batch + at, "\"}", 2);
            at += 2;
            q->pending++;
        }
        q->count--;
        q->start = (q->start + 1) % LOG_SLOTS;
    }
    memcpy(q->batch + at, "]}", 3);
    q->bytes = at + 2;
}

void flush_logs(struct relay *r, struct logs *q, time_t now, unsigned jitter)
{
    if (!*r->config.logs || now < 1577836800 || (!q->count && !q->pending) || now < q->due)
        return;
    /* Longer than a first request may take (transport.c). */
    if (!q->attempts)
        q->deadline = now + 90;
    enum outcome result = REFUSED;
    r->retry_after = 0;
    if (now < q->deadline) {
        result = prepare(r, now);
        if (result == SENT && !q->created) {
            char create[640];
            int n = snprintf(create, sizeof create, "{\"logGroupName\":\"%s\",\"logStreamName\":\"%s\"}",
                             r->config.logs, r->instance);
            result = deliver(r, CREATE_STREAM, create, (size_t)n, now);
            q->created = result == SENT;
        }
        if (result == SENT) {
            if (!q->pending)
                batch(r, q, now);
            if (q->pending)
                result = deliver(r, LOGS, q->batch, q->bytes, now);
        }
    }
    if (result == RETRY && ++q->attempts < 3) {
        long delay = (1L << q->attempts) + jitter % 3;
        if (delay < r->retry_after)
            delay = r->retry_after;
        if (now + delay < q->deadline) {
            r->retries++;
            q->due = now + delay;
            return;
        }
    }
    if (result != SENT)
        r->dropped += q->pending;
    q->pending = q->attempts = 0;
    q->due = now + (q->created ? 5 : 300);
}
