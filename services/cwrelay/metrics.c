/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include "relay.h"
#include <string.h>

/* A protobuf writer over a fixed buffer. A write past the end sets `bad`. */
struct pb {
    uint8_t *p;
    size_t n, cap;
    int bad;
};

static void put(struct pb *b, const void *data, size_t n)
{
    if (b->bad || n > b->cap - b->n) {
        b->bad = 1;
        return;
    }
    memcpy(b->p + b->n, data, n);
    b->n += n;
}

static void varint(struct pb *b, uint64_t v)
{
    uint8_t byte[10];
    size_t n = 0;
    while (v >= 128) {
        byte[n++] = (uint8_t)(v | 128);
        v >>= 7;
    }
    byte[n++] = (uint8_t)v;
    put(b, byte, n);
}

static void fixed64(struct pb *b, unsigned field, uint64_t v)
{
    uint8_t byte[8];
    varint(b, (uint64_t)field << 3 | 1);
    for (int i = 0; i < 8; i++)
        byte[i] = (uint8_t)(v >> (8 * i));
    put(b, byte, 8);
}

/* Field `field` holding the bytes written into `inner`. */
static void nested(struct pb *b, unsigned field, const struct pb *inner)
{
    if (inner->bad) {
        b->bad = 1;
        return;
    }
    varint(b, (uint64_t)field << 3 | 2);
    varint(b, inner->n);
    put(b, inner->p, inner->n);
}

static void text(struct pb *b, unsigned field, const char *s)
{
    varint(b, (uint64_t)field << 3 | 2);
    varint(b, strlen(s));
    put(b, s, strlen(s));
}

/* One gauge: Metric { name = 1, gauge = 5 { data_points = 1 { time = 3, as_int = 6 } } }. */
static void gauge(struct pb *out, const char *name, uint64_t value, uint64_t now_ns)
{
    uint8_t point[32], inner[48], metric[96];
    struct pb dp = {point, 0, sizeof point, 0};
    fixed64(&dp, 3, now_ns);
    fixed64(&dp, 6, value);
    struct pb g = {inner, 0, sizeof inner, 0};
    nested(&g, 1, &dp);
    struct pb m = {metric, 0, sizeof metric, 0};
    text(&m, 1, name);
    nested(&m, 5, &g);
    nested(out, 2, &m);
}

/* One attribute: attributes = 1 { key = 1, value = 2 { string_value = 1 } }. */
static void attribute(struct pb *out, const char *key, const char *value)
{
    uint8_t string[64], pair[96];
    struct pb s = {string, 0, sizeof string, 0};
    text(&s, 1, value);
    struct pb kv = {pair, 0, sizeof pair, 0};
    text(&kv, 1, key);
    nested(&kv, 2, &s);
    nested(out, 1, &kv);
}

size_t encode_metrics(uint8_t *out, size_t cap, const struct relay *r, uint64_t queued,
                      uint64_t rss_kb, uint64_t cpu_ms, const uint64_t console[4], uint64_t now_ns)
{
    uint8_t scope_bytes[1536], resource_bytes[192], value[64], resource_metrics[1792];
    struct pb scope = {scope_bytes, 0, sizeof scope_bytes, 0};
    {
        struct pb name = {value, 0, sizeof value, 0};
        text(&name, 1, "cwrelay");
        nested(&scope, 1, &name);
    }
    gauge(&scope, "cwrelay.sent", r->sent, now_ns);
    gauge(&scope, "cwrelay.refused", r->refused, now_ns);
    gauge(&scope, "cwrelay.retries", r->retries, now_ns);
    gauge(&scope, "cwrelay.dropped", r->dropped, now_ns);
    gauge(&scope, "cwrelay.partial", r->partial, now_ns);
    gauge(&scope, "cwrelay.refreshes", r->refreshes, now_ns);
    gauge(&scope, "cwrelay.circuits", r->circuits, now_ns);
    gauge(&scope, "cwrelay.log_lines_queued", queued, now_ns);
    gauge(&scope, "cwrelay.rss_kb", rss_kb, now_ns);
    gauge(&scope, "cwrelay.cpu_ms", cpu_ms, now_ns);
    gauge(&scope, "cwrelay.console_lost", console[0], now_ns);
    gauge(&scope, "cwrelay.console_malformed", console[1], now_ns);
    gauge(&scope, "cwrelay.console_refused", console[2], now_ns);
    gauge(&scope, "cwrelay.console_terminal_bytes", console[3], now_ns);

    /* The instance id keeps the series of two instances apart. */
    struct pb resource = {resource_bytes, 0, sizeof resource_bytes, 0};
    attribute(&resource, "service.name", "stafeto-cwrelay");
    attribute(&resource, "service.instance.id", r->instance);

    struct pb rm = {resource_metrics, 0, sizeof resource_metrics, 0};
    nested(&rm, 1, &resource);
    nested(&rm, 2, &scope);
    struct pb request = {out, 0, cap, 0};
    nested(&request, 1, &rm);
    return request.bad ? 0 : request.n;
}
