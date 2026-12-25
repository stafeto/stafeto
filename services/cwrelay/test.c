/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#define _GNU_SOURCE
#include "relay.h"
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <openssl/x509_vfy.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

const char *test_metadata, *test_tls, *test_ca;
static struct relay r;
static struct logs q;

/* The line transport.c says of each request; the tests read the counters. */
void relay_say(const char *line)
{
    (void)line;
}

/* A port of 127.0.0.1: with `listening` the kernel takes connections and no one ever answers. */
static const char *port_route(int listening, int *s)
{
    static char route[64];
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof a;
    *s = socket(AF_INET, SOCK_STREAM, 0);
    assert(*s >= 0 && !bind(*s, (struct sockaddr *)&a, sizeof a));
    assert(!listening || !listen(*s, 4));
    assert(!getsockname(*s, (struct sockaddr *)&a, &len));
    snprintf(route, sizeof route, "::127.0.0.1:%d", ntohs(a.sin_port));
    return route;
}

/* What a failed first request leaves: after a wait to its end the short limits follow, after a
 * refusal the long one stays. */
static void first_limits(time_t now)
{
    int silent, closed;
    r.circuit = 0;
    r.failed = 0;
    memset(r.settled, 0, sizeof r.settled);
    /* A port that was free a moment ago: the connection is refused. */
    test_tls = port_route(0, &closed);
    close(closed);
    assert(deliver(&r, METRICS, "x", 1, now) == RETRY && !r.settled[1]);
    test_tls = port_route(1, &silent);
    assert(deliver(&r, METRICS, "x", 1, now) == RETRY && r.settled[1]);
    assert(r.transport_error == CURLE_OPERATION_TIMEDOUT);
    close(silent);
}

/* A certificate with the right name that no root of the bundle signed is refused, and with no
 * store there is no request. */
static void trust(const char *untrusted, const char *good, time_t now)
{
    r.circuit = 0;
    r.failed = 0;
    test_tls = untrusted;
    curl_easy_cleanup(r.upstream);
    r.upstream = NULL;
    assert(deliver(&r, METRICS, "x", 1, now) == RETRY);
    assert(r.transport_error == CURLE_PEER_FAILED_VERIFICATION);
    const char *bundle = test_ca;
    test_ca = "/nonexistent";
    test_tls = good;
    X509_STORE_free(r.anchors);
    r.anchors = NULL;
    assert(!relay_trust(&r) && !r.anchors);
    assert(deliver(&r, METRICS, "x", 1, now) == RETRY);
    assert(r.transport_error == CURLE_SSL_CACERT_BADFILE);
    test_ca = bundle;
}

int main(int argc, char **argv)
{
    assert(argc == 6);
    test_metadata = argv[1];
    test_tls = argv[2];
    test_ca = argv[3];
    assert(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
    assert(valid_region("eu-central-1") && valid_region("us-gov-west-1"));
    assert(!valid_region("eu-central-1.example") && !valid_region("a-1"));
    const char *bad[] = {"logs /ok\nbad value", "metrics 9", "metrics 3601",
                         "metrics 60\nmetrics 10", "logs /group\rheader", "spans x y"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        assert(configure(&r.config, bad[i], strlen(bad[i]), 0));
        assert(!r.config.metrics && !*r.config.spans && !*r.config.logs);
    }
    const char config[] = "prefix\n#stafeto-cloudwatch\nlogs /test\nmetrics 60\nspans /spans\n#next\nbad";
    assert(!configure(&r.config, config, sizeof config - 1, 1));
    assert(r.config.metrics == 60 && !strcmp(r.config.logs, "/test") && !strcmp(r.config.spans, "/spans"));
    char invalid[] = "{\"AccessKeyId\":\"one\",\"AccessKeyId\":\"two\"}";
    assert(!credentials(&r.role, invalid));
    const time_t now = time(NULL);
    assert(prepare(&r, 0) == RETRY);
    assert(prepare(&r, now) == SENT);
    assert(prepare(&r, now + 1) == SENT && r.refreshes == 1);
    uint64_t ms = (uint64_t)now * 1000;
    enqueue(&r, &q, ms, "\xc0\x80", 2);
    enqueue(&r, &q, ms, "discard", 7);
    enqueue(&r, &q, ms, "line \"a\"\n", 9);
    for (int i = 1; i < LOG_SLOTS; i++)
        enqueue(&r, &q, ms + i, "sample", 6);
    assert(r.dropped == 2 && q.count == LOG_SLOTS);
    flush_logs(&r, &q, now, 0);
    assert(q.pending == LOG_SLOTS && q.count == 0 && q.due == now + 7);
    enqueue(&r, &q, ms + 1000, "after", 5);
    flush_logs(&r, &q, now + 6, 0);
    assert(r.retries == 1 && q.pending == LOG_SLOTS);
    flush_logs(&r, &q, now + 7, 0);
    assert(q.pending == 0 && q.count == 1 && q.created);
    enqueue(&r, &q, ms, "earlier", 7);
    flush_logs(&r, &q, now + 12, 0);
    assert(q.count == 1);
    flush_logs(&r, &q, now + 17, 0);
    assert(!q.count && r.sent == 4);
    uint8_t message[] = {10, 0};
    assert(deliver(&r, METRICS, message, sizeof message, now) == SENT);
    assert(r.partial == 1);
    assert(deliver(&r, SPANS, message, sizeof message, now) == SENT);
    assert(r.refreshes == 2);
    assert(deliver(&r, METRICS, message, sizeof message, now) == RETRY && r.retry_after == 7);
    assert(deliver(&r, METRICS, message, sizeof message, now) == REFUSED);
    assert(deliver(&r, SPANS, message, sizeof message, now) == RETRY && r.circuits == 1);
    assert(prepare(&r, now + 299) == RETRY);
    assert(prepare(&r, now + 301) == SENT);
    r.role.expires = now + 1200;
    assert(prepare(&r, now + 362) == SENT);
    assert(r.refreshes == 5);
    /* 10 minutes before the end the service still gives the old credentials: they stay in use,
     * and the next ask waits a minute. */
    const time_t end = r.role.expires;
    assert(prepare(&r, end - 600) == SENT);
    assert(r.refreshes == 5 && r.role.expires == end && *r.role.id && *r.role.token);
    r.role.expires = end - 1;
    assert(prepare(&r, end - 541) == SENT && r.refreshes == 5);
    assert(prepare(&r, end - 540) == SENT && r.refreshes == 6 && r.role.expires == end);
    /* At the end they are used no longer. */
    assert(prepare(&r, end - 20) == RETRY);
    test_tls = argv[4];
    curl_easy_cleanup(r.upstream);
    r.upstream = NULL;
    assert(deliver(&r, METRICS, message, sizeof message, now + 303) == RETRY);
    if (r.transport_error != CURLE_PEER_FAILED_VERIFICATION)
        fprintf(stderr, "wrong host: curl %d (%s)\n", (int)r.transport_error,
                curl_easy_strerror(r.transport_error));
    assert(r.transport_error == CURLE_PEER_FAILED_VERIFICATION);
    trust(argv[5], argv[2], now + 303);
    first_limits(now + 303);
    shutdown_relay(&r);
    assert(!r.role.id[0] && !r.role.secret[0] && !r.role.token[0] && !r.token[0]);
    curl_global_cleanup();
    puts("cwrelay: local checks passed");
}
